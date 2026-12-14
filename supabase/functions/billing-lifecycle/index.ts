// Digital Black Box — Phase 6C Authenticated Subscription Lifecycle Edge Function
// Supports:
//   * `cancel_subscription`: End-of-period Razorpay cancellation (`cancel_at_cycle_end: 1` for
//     ACTIVE, `0` for PAST_DUE/PENDING/HALTED to stop retries while DB preserves paid period).
//   * `reconcile_subscription`: Missed-webhook recovery (`GET /subscriptions/:id` +
//     `GET /invoices?subscription_id=:id`), pending superseded-sub cancellation retry,
//     and automatic overdue downgrade to FREE (or BETA_GRANDFATHERED PRO restoration).
//   * `upgrade_quote`: Transparent PRO -> BUSINESS upgrade pricing, immediate timing,
//     auto-cancellation of old PRO subscription on verified capture, & failure protection.
//
// Security guarantees:
//   * Multi-layer fail-closed production block (BILLING_ENVIRONMENT + RAZORPAY_TEST_MODE_ENABLED + DB config).
//   * Strictly verifies user JWT (ECC P-256 / ES256 & legacy HS256) via Supabase Auth.
//   * Preserves BETA_GRANDFATHERED complimentary PRO access and customer data at all times.
//   * Rejects `rzp_live_*` keys (`403 LIVE_PAYMENTS_FORBIDDEN`).

import {
  assertBillingRuntimeEnv,
  assertRazorpayKeyForMode,
  cancelRazorpaySubscription,
  razorpayApiRequest,
  epochSecondsToIsoOrNull,
  fetchRazorpaySubscriptionAndInvoices,
  isValidRazorpayInvoiceId,
  isValidHexSha256,
  isValidRazorpayPaymentId,
  isValidRazorpayPlanId,
  isValidRazorpaySubscriptionId,
  resolveRazorpayCredentialsForMode,
  resolveRazorpayPlanIdForMode,
  sanitizeRazorpayHostedUrl,
  verifyCapturedSubscriptionChargeWithRazorpay,
} from "../_shared/razorpay.ts";
import { checkBillingDatabaseMode, cancelVerifiedSuperseded, providerSubscriptionMatches } from "../_shared/billing_guard.ts";
import { jsonResponse, readBoundedJson } from "../_shared/security.ts";
import {
  initAdminContext,
  normalizeEnvSecret,
  verifyAuthenticatedUserJwt,
} from "../_shared/supabase.ts";

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  // 1. Fail-closed Dual-Mode Lifecycle Gate (NEVER blocked by emergency checkout kill switch!)
  const envCheck = assertBillingRuntimeEnv("lifecycle");
  if (!envCheck.ok) {
    return jsonResponse({ error: envCheck.error, error_code: envCheck.errorCode }, envCheck.status);
  }

  const ctx = initAdminContext();
  if (!ctx.ok) {
    return jsonResponse({ error: ctx.error }, 500);
  }
  const { supabaseUrl, admin } = ctx;

  // 2. Authenticate customer strictly from Supabase Auth BEFORE checking Razorpay config
  const authResult = await verifyAuthenticatedUserJwt(supabaseUrl, req);
  if (!authResult.ok) {
    return jsonResponse({ error: authResult.error }, authResult.status);
  }
  const userId = authResult.userId;

  // 3. Validate Razorpay credentials strictly for active billing mode
  const { keyId: razorpayKeyId, keySecret: razorpayKeySecret } = resolveRazorpayCredentialsForMode(
    envCheck.mode,
  );
  const keyCheck = assertRazorpayKeyForMode(razorpayKeyId, envCheck.mode);
  if (!keyCheck.ok) {
    return jsonResponse({ error: keyCheck.error, error_code: keyCheck.errorCode }, keyCheck.status);
  }
  if (!razorpayKeySecret || razorpayKeySecret.length < 12) {
    return jsonResponse(
      { error: `Razorpay ${envCheck.mode}-mode secret is not configured.`, error_code: "PAYMENTS_NOT_CONFIGURED" },
      503,
    );
  }

  const dbGate = await checkBillingDatabaseMode(admin, envCheck.mode);
  if (!dbGate.ok) return jsonResponse({ error: dbGate.error, error_code: dbGate.errorCode }, dbGate.status);

  const parsed = await readBoundedJson(req, 16_384);
  if (!parsed.ok) {
    return jsonResponse({ error: parsed.error }, parsed.status);
  }
  const body = parsed.data;
  const action = String(body.action || "").trim();

  // ---------------------------------------------------------------------------
  // Action 1: Cancel active/retrying paid Razorpay subscription at period end
  // ---------------------------------------------------------------------------
  if (action === "cancel_subscription") {
    if (body.confirm_cancel !== true) {
      return jsonResponse(
        {
          error: "Explicit user confirmation (confirm_cancel=true) is required to cancel a subscription.",
          error_code: "CONFIRMATION_REQUIRED",
        },
        400,
      );
    }

    const { data: subRow, error: subErr } = await admin
      .from("user_subscriptions")
      .select(
        "owner_id, plan_code, status, beta_grandfathered, billing_provider, is_test_subscription, external_subscription_id, provider_status, current_period_end, cancel_at_period_end, downgrade_target_plan_code",
      )
      .eq("owner_id", userId)
      .maybeSingle();

    if (subErr || !subRow) {
      return jsonResponse(
        { error: "No active paid subscription found for this account.", error_code: "NO_ACTIVE_PAID_SUBSCRIPTION" },
        409,
      );
    }

    if (
      subRow.billing_provider === "BETA_COMPLIMENTARY" ||
      (subRow.beta_grandfathered && subRow.billing_provider !== "RAZORPAY")
    ) {
      return jsonResponse(
        {
          error: "Complimentary Closed Beta PRO access has no recurring Razorpay subscription to cancel.",
          error_code: "BETA_SUBSCRIPTION_NOT_BILLABLE",
        },
        409,
      );
    }

    const extSubId = String(subRow.external_subscription_id || "").trim();
    if (subRow.billing_provider !== "RAZORPAY" || !isValidRazorpaySubscriptionId(extSubId)) {
      return jsonResponse(
        { error: "No active Razorpay recurring subscription to cancel.", error_code: "NO_ACTIVE_PAID_SUBSCRIPTION" },
        409,
      );
    }

    if (subRow.is_test_subscription !== envCheck.isTestMode) {
      return jsonResponse({ error: "Subscription billing mode mismatch.", error_code: "SUBSCRIPTION_ENVIRONMENT_MISMATCH" }, 409);
    }
    if (subRow.cancel_at_period_end) {
      return jsonResponse(
        {
          canceled: true,
          already_scheduled: true,
          plan_code: subRow.plan_code,
          status: subRow.status,
          provider_status: subRow.provider_status,
          cancel_at_period_end: true,
          access_until: subRow.current_period_end,
          downgrade_target_plan_code:
            subRow.downgrade_target_plan_code || (subRow.beta_grandfathered ? "PRO" : "FREE"),
        },
        200,
      );
    }

    // For ACTIVE subscriptions -> cancel_at_cycle_end: 1 (auto-renewal off; access through cycle end).
    // For PAST_DUE (PENDING/HALTED) -> cancel_at_cycle_end: 0 stops Razorpay retry charges immediately,
    // while our DB still honors any remaining already-paid `current_period_end > now()`.
    const provStatusUpper = String(subRow.provider_status || "ACTIVE").trim().toUpperCase();
    const cancelAtCycleEnd = !(subRow.status === "PAST_DUE" || provStatusUpper === "PENDING" || provStatusUpper === "HALTED");

    const remote = await razorpayApiRequest("GET", `/subscriptions/${encodeURIComponent(extSubId)}`, keyCheck.keyId, razorpayKeySecret, undefined, envCheck.mode);
    if (!remote.ok || !providerSubscriptionMatches(remote.data, extSubId, userId)) {
      return jsonResponse({ error: "Provider subscription ownership could not be verified.", error_code: "SUBSCRIPTION_VERIFICATION_FAILED" }, remote.ok ? 409 : 503);
    }
    const cancelRes = await cancelRazorpaySubscription(
      keyCheck.keyId,
      razorpayKeySecret,
      extSubId,
      cancelAtCycleEnd,
      envCheck.mode,
    );
    if (!cancelRes.ok) {
      return jsonResponse(
        { error: cancelRes.error, error_code: cancelRes.errorCode },
        cancelRes.status,
      );
    }

    const { data: schedRows, error: schedErr } = await admin.rpc(
      "schedule_razorpay_subscription_cancellation",
      {
        p_owner_id: userId,
        p_provider_subscription_id: extSubId,
        p_provider_status: cancelRes.providerStatus,
        p_current_period_end: cancelRes.currentEndIso || subRow.current_period_end,
        p_actor_id: "billing-lifecycle",
        p_metadata: {
          cancel_at_cycle_end_requested: cancelAtCycleEnd,
          provider_already_canceled: cancelRes.alreadyCanceled,
          reason: String(body.reason || "").trim().slice(0, 200),
          billing_mode: envCheck.mode,
        },
      },
    );

    if (schedErr || !Array.isArray(schedRows) || schedRows.length === 0) {
      const msg = schedErr?.message || "";
      if (msg.includes("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")) {
        return jsonResponse(
          { error: "Test-mode payments are blocked in production.", error_code: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION" },
          403,
        );
      }
      return jsonResponse({ error: "Failed to persist subscription cancellation." }, 500);
    }

    const resRow = schedRows[0] as {
      plan_code: string;
      status: string;
      provider_status: string;
      cancel_at_period_end: boolean;
      current_period_end: string | null;
      downgrade_target_plan_code: string | null;
      already_scheduled: boolean;
    };

    return jsonResponse(
      {
        canceled: true,
        already_scheduled: Boolean(resRow.already_scheduled),
        plan_code: resRow.plan_code,
        status: resRow.status,
        provider_status: resRow.provider_status,
        cancel_at_period_end: Boolean(resRow.cancel_at_period_end),
        access_until: resRow.current_period_end,
        downgrade_target_plan_code: resRow.downgrade_target_plan_code,
      },
      200,
    );
  }

  // ---------------------------------------------------------------------------
  // Action 2: Reconcile missed webhooks, retry pending superseded-sub cancels,
  //           and enforce overdue automatic downgrade cleanly
  // ---------------------------------------------------------------------------
  if (action === "reconcile_subscription") {
    const actionsTaken: string[] = [];

    const { data: subRow, error: subErr } = await admin
      .from("user_subscriptions")
      .select(
        "owner_id, plan_code, status, beta_grandfathered, billing_provider, is_test_subscription, external_subscription_id, provider_status, current_period_start, current_period_end, next_billing_at, cancel_at_period_end, superseded_subscription_id, superseded_cancel_status",
      )
      .eq("owner_id", userId)
      .maybeSingle();

    if (subErr) return jsonResponse({ error: "Subscription lookup failed." }, 503);
    if (!subRow) {
      return jsonResponse({ reconciled: true, actions_taken: ["no_subscription_row"] }, 200);
    }

    if (subRow.billing_provider === "RAZORPAY" && subRow.is_test_subscription !== envCheck.isTestMode) {
      return jsonResponse({ error: "Subscription billing mode mismatch.", error_code: "SUBSCRIPTION_ENVIRONMENT_MISMATCH" }, 409);
    }
    // Recover a first purchase for a FREE account, before an external subscription is bound.
    // No browser-supplied IDs, no synthetic webhook signatures, and no new provider charge.
    // Leave ambiguous/multiple checkouts and paid-plan upgrades for separate recovery.
    if (subRow.plan_code === "FREE" && subRow.status === "ACTIVE" &&
        !subRow.beta_grandfathered && !subRow.external_subscription_id) {
      const { data: pendingRows, error: pendingErr } = await admin
        .from("payment_transactions")
        .select("id, plan_code, provider_plan_id, provider_subscription_id, amount_minor, currency_code, created_at")
        .eq("owner_id", userId)
        .eq("billing_provider", "RAZORPAY")
        .eq("is_test_mode", envCheck.isTestMode)
        .in("status", ["CREATED", "PENDING", "AUTHENTICATED"])
        .is("provider_payment_id", null)
        .order("created_at", { ascending: false })
        .limit(2);
      if (pendingErr) return jsonResponse({ error: "Pending checkout lookup failed." }, 503);
      if (pendingRows && pendingRows.length > 1) {
        return jsonResponse({ error: "Multiple pending checkouts require review.", error_code: "AMBIGUOUS_PENDING_CHECKOUT" }, 409);
      }
      const pending = pendingRows?.[0];
      if (pending) {
        const pendingSubId = String(pending.provider_subscription_id || "");
        const pendingPlan = String(pending.plan_code || "");
        if (!isValidRazorpaySubscriptionId(pendingSubId) || !["PRO", "BUSINESS"].includes(pendingPlan)) {
          return jsonResponse({ error: "Checkout is not yet ready for recovery.", error_code: "PENDING_CHECKOUT_NOT_READY" }, 409);
        }
        const { data: pendingPlanRow, error: pendingPlanErr } = await admin
          .from("subscription_plans")
          .select("plan_code, price_monthly_minor, razorpay_test_plan_id, razorpay_live_plan_id")
          .eq("plan_code", pendingPlan).eq("is_active", true).maybeSingle();
        if (pendingPlanErr) return jsonResponse({ error: "Billing plan lookup failed." }, 503);
        const expectedPlan = pendingPlanRow ? resolveRazorpayPlanIdForMode(
          pendingPlan, envCheck.mode, pendingPlanRow.razorpay_test_plan_id, pendingPlanRow.razorpay_live_plan_id,
        ) : "";
        const dbPlan = envCheck.isTestMode ? pendingPlanRow?.razorpay_test_plan_id : pendingPlanRow?.razorpay_live_plan_id;
        const expectedAmount = Number(pendingPlanRow?.price_monthly_minor);
        if (!isValidRazorpayPlanId(expectedPlan) || expectedPlan !== dbPlan ||
            pending.provider_plan_id !== expectedPlan || !Number.isInteger(expectedAmount) ||
            expectedAmount <= 0 || Number(pending.amount_minor) !== expectedAmount || pending.currency_code !== "INR") {
          return jsonResponse({ error: "Pending checkout plan or price mismatch.", error_code: "PENDING_CHECKOUT_PLAN_MISMATCH" }, 409);
        }
        // Use an existing authenticated charge event as signature evidence; don't trust client data.
        const { data: events, error: eventErr } = await admin.from("billing_webhook_events")
          .select("provider_event_id, provider_payment_id, provider_invoice_id, payload_sha256")
          .eq("owner_id", userId).eq("provider", "RAZORPAY")
          .eq("provider_subscription_id", pendingSubId).eq("signature_verified", true)
          .in("event_type", ["subscription.charged", "payment.captured", "invoice.paid"])
          .order("event_created_at", { ascending: false }).limit(10);
        if (eventErr) return jsonResponse({ error: "Signed charge evidence lookup failed." }, 503);
        const evidence = (events || []).filter((e) =>
          isValidRazorpayPaymentId(String(e.provider_payment_id || "")) &&
          isValidRazorpayInvoiceId(String(e.provider_invoice_id || "")) &&
          isValidHexSha256(String(e.payload_sha256 || "")));
        const distinctCharges = new Set(evidence.map((e) => `${e.provider_payment_id}|${e.provider_invoice_id}`));
        if (distinctCharges.size !== 1) {
          return jsonResponse({ error: "Missing or ambiguous signed charge evidence; no plan activated.", error_code: "PENDING_CHECKOUT_EVIDENCE_REQUIRED" }, 409);
        }
        const event = evidence[0];
        const charge = await verifyCapturedSubscriptionChargeWithRazorpay(keyCheck.keyId, razorpayKeySecret, {
          paymentId: String(event.provider_payment_id), subscriptionId: pendingSubId,
          invoiceIdHint: String(event.provider_invoice_id), expectedPlanId: expectedPlan,
          expectedAmountMinor: expectedAmount, expectedOwnerId: userId,
          expectedPlanCode: pendingPlan, expectedMode: envCheck.mode,
        });
        if (!charge.ok) return jsonResponse({ error: charge.error, error_code: charge.errorCode, retryable: charge.retryable }, charge.status);
        if (charge.paidCount !== 1 || !charge.currentStartIso || !charge.currentEndIso ||
            !charge.paymentCreatedAtIso || Date.parse(charge.currentEndIso) <= Date.now() ||
            Date.parse(charge.currentStartIso) > Date.now() ||
            Date.parse(charge.paymentCreatedAtIso) < Math.floor(Date.parse(pending.created_at) / 1000) * 1000) {
          return jsonResponse({ error: "Initial payment or current billing period requires review.", error_code: "PENDING_CHECKOUT_PERIOD_MISMATCH" }, 409);
        }
        // Atomic, service-role-only existing RPC retains replay and stale-event protection.
        const { data: recovered, error: recoveryErr } = await admin.rpc("apply_razorpay_verified_charge_v2", {
          p_owner_id: userId, p_plan_code: pendingPlan, p_provider_plan_id: charge.planId,
          p_provider_subscription_id: charge.subscriptionId, p_provider_invoice_id: charge.invoiceId,
          p_provider_payment_id: charge.paymentId, p_amount_minor: charge.amountMinor, p_currency_code: "INR",
          p_signature_verified: true, p_provider_status_verified: true,
          p_current_period_start: charge.currentStartIso, p_current_period_end: charge.currentEndIso,
          p_next_billing_at: charge.nextBillingAtIso, p_provider_status: charge.subscriptionStatus.toUpperCase(),
          p_invoice_short_url: charge.invoiceShortUrl, p_event_created_at: charge.paymentCreatedAtIso,
          p_actor_type: "SYSTEM", p_actor_id: "billing-reconcile-initial",
          p_metadata: { billing_mode: envCheck.mode, reconciled_missed_webhook: true,
            signed_provider_event_id: event.provider_event_id, paid_count: charge.paidCount, method: charge.method },
        });
        if (recoveryErr || !Array.isArray(recovered) || recovered.length !== 1) {
          return jsonResponse({ error: "Verified initial payment could not be persisted.", error_code: "PAYMENT_RECOVERY_FAILED", retryable: true }, 503);
        }
        const row = recovered[0];
        // Confirm actual entitlement, not merely that a ledger row was returned.
        const { data: active, error: activeErr } = await admin.from("user_subscriptions")
          .select("plan_code,status,external_subscription_id,is_test_subscription")
          .eq("owner_id", userId).maybeSingle();
        if (activeErr) return jsonResponse({ error: "Recovered subscription lookup failed." }, 503);
        if (!active || active.external_subscription_id !== pendingSubId || active.plan_code !== pendingPlan ||
            active.status !== "ACTIVE" || active.is_test_subscription !== envCheck.isTestMode) {
          return jsonResponse({ error: "Charge recorded but entitlement not activated; review required.", error_code: "PAYMENT_RECOVERY_REVIEW" }, 409);
        }
        return jsonResponse({ reconciled: true, actions_taken: [row.already_processed ? "initial_payment_already_processed" : "recovered_initial_paid_invoice"], subscription: active }, 200);
      }
    }

    // 2A. Retry any pending superseded-subscription cancellation (prevents double billing after 5xx!)
    const supId = String(subRow.superseded_subscription_id || "").trim();
    if (
      isValidRazorpaySubscriptionId(supId) &&
      (subRow.superseded_cancel_status === "PENDING" || subRow.superseded_cancel_status === "RETRY_PENDING")
    ) {
      const supCancel = await cancelVerifiedSuperseded(admin, keyCheck.keyId, razorpayKeySecret, userId, supId, envCheck.mode);
      actionsTaken.push(supCancel.ok ? "superseded_subscription_canceled" : "superseded_cancel_retry_deferred");
    }

    // 2B. Poll live Razorpay subscription & invoices when a RAZORPAY subscription is bound
    const extSubId = String(subRow.external_subscription_id || "").trim();
    if (subRow.billing_provider === "RAZORPAY" && isValidRazorpaySubscriptionId(extSubId)) {
      const fetched = await fetchRazorpaySubscriptionAndInvoices(keyCheck.keyId, razorpayKeySecret, extSubId, envCheck.mode);
      if (!fetched.ok) {
        return jsonResponse(
          { error: fetched.error, error_code: fetched.errorCode, actions_taken: actionsTaken },
          fetched.status,
        );
      }

      const rzpSub = fetched.subscription;
      if (!providerSubscriptionMatches(rzpSub, extSubId, userId)) {
        return jsonResponse({ error: "Provider subscription ownership mismatch.", error_code: "SUBSCRIPTION_IDENTITY_MISMATCH" }, 409);
      }
      const rzpInvoices = [...fetched.invoices].sort(
        (a, b) => Number(a.paid_at || a.created_at || 0) - Number(b.paid_at || b.created_at || 0),
      );
      const liveProvStatus = String(rzpSub.status || "active").trim().toUpperCase();

      // Recover any missed `paid` invoice with a captured payment!
      const { data: planRow } = await admin
        .from("subscription_plans")
        .select("plan_code, price_monthly_minor, razorpay_test_plan_id, razorpay_live_plan_id, is_active")
        .eq("plan_code", subRow.plan_code)
        .eq("is_active", true)
        .maybeSingle();

      const expectedRzpPlanId = planRow
        ? resolveRazorpayPlanIdForMode(
            String(subRow.plan_code),
            envCheck.mode,
            planRow.razorpay_test_plan_id,
            planRow.razorpay_live_plan_id,
          )
        : "";

      let retryShortUrl: string | null = null;
      let hadRetryableInvoiceError = false;
      for (const inv of rzpInvoices) {
        const invStatus = String(inv.status || "").trim().toLowerCase();
        const invId = String(inv.id || "").trim();
        const payId = String(inv.payment_id || "").trim();

        if (!retryShortUrl && (invStatus === "issued" || invStatus === "partially_paid")) {
          retryShortUrl = sanitizeRazorpayHostedUrl(inv.short_url);
        }

        if (
          invStatus === "paid" &&
          isValidRazorpayInvoiceId(invId) &&
          isValidRazorpayPaymentId(payId) &&
          planRow &&
          Number(planRow.price_monthly_minor) > 0 &&
          isValidRazorpayPlanId(expectedRzpPlanId)
        ) {
          const { data: existingCap, error: existingErr } = await admin
            .from("payment_transactions")
            .select("id")
            .eq("provider_payment_id", payId)
            .eq("owner_id", userId)
            .eq("provider_subscription_id", extSubId)
            .eq("billing_provider", "RAZORPAY")
            .eq("is_test_mode", envCheck.isTestMode)
            .in("status", ["CAPTURED", "PARTIALLY_REFUNDED", "REFUNDED", "DISPUTED"])
            .maybeSingle();

          if (existingErr) return jsonResponse({ error: "Payment lookup failed." }, 503);
          if (!existingCap) {
            const chargeCheck = await verifyCapturedSubscriptionChargeWithRazorpay(
              keyCheck.keyId,
              razorpayKeySecret,
              {
                paymentId: payId,
                subscriptionId: extSubId,
                invoiceIdHint: invId,
                expectedPlanId: expectedRzpPlanId,
                expectedAmountMinor: Number(planRow.price_monthly_minor),
                expectedOwnerId: userId,
                expectedPlanCode: String(subRow.plan_code),
                allowCompletedSubscription: true,
                expectedMode: envCheck.mode,
              },
            );
            if (!chargeCheck.ok && chargeCheck.retryable) {
              hadRetryableInvoiceError = true;
              actionsTaken.push(`invoice_verification_retry_deferred:${invId}`);
              continue;
            }
            if (chargeCheck.ok) {
              const { data: recoveryRows, error: recoveryErr } = await admin.rpc("apply_razorpay_verified_charge_v2", {
                p_owner_id: userId,
                p_plan_code: String(subRow.plan_code),
                p_provider_plan_id: chargeCheck.planId,
                p_provider_subscription_id: chargeCheck.subscriptionId,
                p_provider_invoice_id: chargeCheck.invoiceId,
                p_provider_payment_id: chargeCheck.paymentId,
                p_amount_minor: chargeCheck.amountMinor,
                p_currency_code: "INR",
                p_signature_verified: true,
                p_provider_status_verified: true,
                p_current_period_start: chargeCheck.currentStartIso,
                p_current_period_end: chargeCheck.currentEndIso,
                p_next_billing_at: chargeCheck.nextBillingAtIso,
                p_provider_status: chargeCheck.subscriptionStatus.toUpperCase(),
                p_invoice_short_url: chargeCheck.invoiceShortUrl,
                p_event_created_at: chargeCheck.paymentCreatedAtIso,
                p_actor_type: "SYSTEM",
                p_actor_id: "billing-reconcile",
                p_metadata: {
                  reconciled_missed_webhook: true,
                  method: chargeCheck.method,
                  paid_count: chargeCheck.paidCount,
                  billing_mode: envCheck.mode,
                },
              });
              if (
                recoveryErr ||
                !Array.isArray(recoveryRows) ||
                recoveryRows.length !== 1
              ) {
                return jsonResponse(
                  {
                    error: "Verified payment could not be persisted.",
                    error_code: "PAYMENT_RECOVERY_FAILED",
                    retryable: true,
                    actions_taken: actionsTaken,
                  },
                  503,
                );
              }

              actionsTaken.push(
                recoveryRows[0].already_processed
                  ? `invoice_already_processed:${invId}`
                  : `recovered_paid_invoice:${invId}`
              );
            }
          }
        }
      }

      if (hadRetryableInvoiceError) {
        return jsonResponse(
          {
            error: "Razorpay invoice verification temporarily unavailable. Retry billing sync shortly.",
            error_code: "PROVIDER_VERIFICATION_UNAVAILABLE",
            retryable: true,
            actions_taken: actionsTaken,
          },
          503,
        );
      }

      if (!retryShortUrl && (liveProvStatus === "PENDING" || liveProvStatus === "HALTED")) {
        retryShortUrl = sanitizeRazorpayHostedUrl(rzpSub.short_url);
      }

      const liveStartIso = epochSecondsToIsoOrNull(rzpSub.current_start);
      const liveEndIso = epochSecondsToIsoOrNull(rzpSub.current_end);
      const liveNextIso =
        liveProvStatus === "CANCELLED" || liveProvStatus === "COMPLETED" || liveProvStatus === "HALTED"
          ? null
          : epochSecondsToIsoOrNull(rzpSub.charge_at) || liveEndIso;
      const hasScheduledCancel =
        Boolean(rzpSub.cancel_at_cycle_end) ||
        Boolean(rzpSub.ended_at && liveProvStatus === "ACTIVE") ||
        Boolean(subRow.cancel_at_period_end);

      const { data: syncRows, error: syncErr } = await admin.rpc(
        "sync_razorpay_subscription_snapshot",
        {
          p_owner_id: userId,
          p_provider_subscription_id: extSubId,
          p_provider_status: liveProvStatus,
          p_current_period_start: liveStartIso,
          p_current_period_end: liveEndIso,
          p_next_billing_at: liveNextIso,
          p_payment_retry_url: retryShortUrl,
          p_has_scheduled_cancel: hasScheduledCancel,
        },
      );

      if (syncErr || !Array.isArray(syncRows) || syncRows.length !== 1) {
        const msg = syncErr?.message || "";
        if (msg.includes("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")) {
          return jsonResponse(
            { error: "Test-mode payments are blocked in production.", error_code: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION" },
            403,
          );
        }
        return jsonResponse({ error: "Failed to synchronize reconciled subscription snapshot." }, 500);
      }
      actionsTaken.push(`synced_provider_status:${liveProvStatus}`);
      return jsonResponse(
        {
          reconciled: true,
          actions_taken: actionsTaken,
          subscription: Array.isArray(syncRows) && syncRows.length > 0 ? syncRows[0] : null,
        },
        200,
      );
    }

    // 2C. Run overdue expiry check even when no external subscription is bound
    const { data: expRows, error: expErr } = await admin.rpc("expire_overdue_subscriptions", {
      p_owner_id: userId,
    });
    if (expErr) return jsonResponse({ error: "Subscription expiry check failed." }, 503);
    if (Array.isArray(expRows) && expRows.length > 0) {
      actionsTaken.push("expired_overdue_subscription");
    }

    return jsonResponse(
      {
        reconciled: true,
        actions_taken: actionsTaken.length > 0 ? actionsTaken : ["already_in_sync"],
      },
      200,
    );
  }

  // ---------------------------------------------------------------------------
  // Action 3: Transparent server-authoritative PRO -> BUSINESS upgrade quote
  // ---------------------------------------------------------------------------
  if (action === "upgrade_quote") {
    const { data: subRow } = await admin
      .from("user_subscriptions")
      .select("plan_code, status, beta_grandfathered, billing_provider, current_period_end, provider_status")
      .eq("owner_id", userId)
      .maybeSingle();

    const { data: bizPlan } = await admin
      .from("subscription_plans")
      .select("plan_code, display_name, price_monthly_minor, max_active_devices, telemetry_retention_days, incident_retention_days")
      .eq("plan_code", "BUSINESS")
      .eq("is_active", true)
      .maybeSingle();

    if (!bizPlan) {
      return jsonResponse({ error: "BUSINESS plan is unavailable." }, 404);
    }

    const curPlan = String(subRow?.plan_code || "FREE").toUpperCase();
    const curStatus = String(subRow?.status || "ACTIVE").toUpperCase();
    if (curPlan === "BUSINESS" && curStatus === "ACTIVE") {
      return jsonResponse(
        { error: "Your account is already on an active BUSINESS plan.", error_code: "PLAN_ALREADY_ACTIVE" },
        409,
      );
    }

    const hasPaidPro = curPlan === "PRO" && subRow?.billing_provider === "RAZORPAY";
    const isBeta = Boolean(subRow?.beta_grandfathered);
    return jsonResponse(
      {
        current_plan_code: curPlan,
        current_status: curStatus,
        target_plan_code: "BUSINESS",
        target_price_monthly_minor: Number(bizPlan.price_monthly_minor),
        target_price_display: `₹${Math.round(Number(bizPlan.price_monthly_minor) / 100)}/month`,
        effective_timing: "IMMEDIATE_ON_VERIFIED_CAPTURE",
        proration_applied: false,
        replaces_existing_paid_pro: hasPaidPro,
        upi_and_card_compatible: true,
        disclosure: hasPaidPro
          ? "Upgrading to BUSINESS charges ₹999/month today and starts a fresh 30-day BUSINESS cycle immediately (no proration). Your existing PRO Razorpay subscription is canceled automatically ONLY after BUSINESS payment is verified — preventing duplicate charges. If payment fails, your active PRO access continues uninterrupted."
          : isBeta
          ? "Upgrading to BUSINESS charges ₹999/month and enables up to 20 active devices, 30-day telemetry history, and fleet analytics immediately after verified capture. Your complimentary Closed Beta PRO status remains protected and is automatically restored if you ever cancel BUSINESS."
          : "Activating BUSINESS charges ₹999/month and enables up to 20 active devices, 30-day telemetry history, and fleet analytics immediately after verified capture.",
      },
      200,
    );
  }

  return jsonResponse({ error: "Unsupported billing lifecycle action." }, 400);
});
