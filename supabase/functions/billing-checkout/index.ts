// Digital Black Box — Authenticated Razorpay Test-Mode Subscription Checkout Edge Function
// Strictly verifies incoming customer JWT (ECC P-256 / ES256 or legacy HS256) via Supabase Auth
// (`GET /auth/v1/user`) and resolves admin credentials from `SUPABASE_SECRET_KEYS` (e.g.
// `phase6b_staging`) with backward-compatible production fallback.
// Hardened Phase 6B security guarantees:
//   * Multi-layer fail-closed production block (BILLING_ENVIRONMENT + RAZORPAY_TEST_MODE_ENABLED + DB config).
//   * Atomic checkout reservation (`reserve_razorpay_checkout_slot`) BEFORE calling Razorpay API so
//     concurrent clicks/tabs NEVER create duplicate Razorpay subscriptions.
//   * Official Razorpay subscription signature verified against SERVER-STORED `subscription_id`:
//     HMAC_SHA256(razorpay_payment_id + "|" + stored_subscription_id, RAZORPAY_KEY_SECRET).
//   * Live Razorpay API verification of CAPTURED payment + PAID invoice + ACTIVE subscription +
//     EXACT INR plan amount + matching Razorpay plan_id + non-empty matching `notes.owner_id`.
//   * Preserves complimentary `BETA_GRANDFATHERED` PRO access and never trusts client ownership/price.

import {
  assertBillingRuntimeEnv,
  assertRazorpayKeyForMode,
  isValidHexSha256,
  isValidRazorpayPaymentId,
  isValidRazorpayPlanId,
  isValidRazorpaySubscriptionId,
  razorpayApiRequest,
  resolveRazorpayCredentialsForMode,
  resolveRazorpayPlanIdForMode,
  verifyCapturedSubscriptionChargeWithRazorpay,
  verifyRazorpaySubscriptionSignature,
} from "../_shared/razorpay.ts";
import { checkBillingDatabaseMode, cancelVerifiedSuperseded } from "../_shared/billing_guard.ts";
import { jsonResponse, readBoundedJson } from "../_shared/security.ts";
import {
  initAdminContext,
  normalizeEnvSecret,
  verifyAuthenticatedUserJwt,
} from "../_shared/supabase.ts";

const PAID_PLAN_CODES = new Set(["PRO", "BUSINESS"]);

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  // 1. Fail-closed Dual-Mode Billing Gate (live in production ONLY when explicitly enabled;
  //    test ONLY in staging/development; emergency kill switch enforced strictly on create_subscription!)
  const envCheck = assertBillingRuntimeEnv("lifecycle");
  if (!envCheck.ok) {
    return jsonResponse({ error: envCheck.error, error_code: envCheck.errorCode }, envCheck.status);
  }

  const ctx = initAdminContext();
  if (!ctx.ok) {
    return jsonResponse({ error: ctx.error }, 500);
  }
  const { supabaseUrl, admin } = ctx;

  // 2. Authenticate customer strictly from Supabase Auth BEFORE checking Razorpay key config
  const authResult = await verifyAuthenticatedUserJwt(supabaseUrl, req);
  if (!authResult.ok) {
    return jsonResponse({ error: authResult.error }, authResult.status);
  }
  const userId = authResult.userId;
  const userEmail = authResult.email;

  // 3. Validate Razorpay credentials strictly for active billing mode (rzp_live_* ONLY in live; rzp_test_* ONLY in test)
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
  // Action 1: Reserve atomic checkout slot & create/reuse Razorpay subscription
  // ---------------------------------------------------------------------------
  if (action === "create_subscription") {
    // Enforce emergency kill switch ONLY on new checkouts (never blocks verify/cancel/reconcile/refund!)
    const checkoutEnvCheck = assertBillingRuntimeEnv("new_checkout");
    if (!checkoutEnvCheck.ok) {
      return jsonResponse(
        { error: checkoutEnvCheck.error, error_code: checkoutEnvCheck.errorCode },
        checkoutEnvCheck.status,
      );
    }

    const checkoutGate = await checkBillingDatabaseMode(admin, envCheck.mode, "NEW_CHECKOUT");
    if (!checkoutGate.ok) return jsonResponse({ error: checkoutGate.error, error_code: checkoutGate.errorCode }, checkoutGate.status);

    const planCode = String(body.plan_code || "").trim().toUpperCase();
    if (!PAID_PLAN_CODES.has(planCode)) {
      return jsonResponse(
        { error: "Only paid plans (PRO or BUSINESS) require checkout.", error_code: "INVALID_PLAN_CODE" },
        400,
      );
    }

    const { data: planRow, error: planErr } = await admin
      .from("subscription_plans")
      .select("plan_code, display_name, currency_code, price_monthly_minor, razorpay_test_plan_id, razorpay_live_plan_id, is_active")
      .eq("plan_code", planCode)
      .eq("is_active", true)
      .maybeSingle();

    if (planErr || !planRow) {
      return jsonResponse({ error: "Selected subscription plan is unavailable." }, 404);
    }

    const rzpPlanId = resolveRazorpayPlanIdForMode(
      planCode,
      envCheck.mode,
      planRow.razorpay_test_plan_id,
      planRow.razorpay_live_plan_id,
    );
    if (!isValidRazorpayPlanId(rzpPlanId)) {
      return jsonResponse(
        {
          error: `Razorpay ${envCheck.mode} plan ID is not configured for ${planCode}.`,
          error_code: "RAZORPAY_PLAN_NOT_CONFIGURED",
        },
        503,
      );
    }

    // Step 1A: Atomically reserve checkout slot BEFORE calling Razorpay API
    //          (prevents duplicate Razorpay subscriptions on double-clicks / concurrent tabs!)
    const { data: slotRows, error: slotErr } = await admin.rpc("reserve_razorpay_checkout_slot", {
      p_owner_id: userId,
      p_plan_code: planCode,
      p_provider_plan_id: rzpPlanId,
    });

    if (slotErr || !Array.isArray(slotRows) || slotRows.length === 0) {
      const msg = slotErr?.message || "";
      if (msg.includes("BILLING_CHECKOUT_PAUSED")) {
        return jsonResponse(
          {
            error: "New subscription purchases are temporarily paused for maintenance. Existing subscriptions remain unaffected.",
            error_code: "BILLING_CHECKOUT_PAUSED",
          },
          503,
        );
      }
      if (msg.includes("LIVE_PAYMENTS_DISABLED_IN_PRODUCTION")) {
        return jsonResponse(
          { error: "Live payments are currently disabled in production.", error_code: "LIVE_PAYMENTS_DISABLED" },
          503,
        );
      }
      if (msg.includes("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION") || msg.includes("TEST_PLAN_FORBIDDEN_IN_PRODUCTION")) {
        return jsonResponse(
          { error: "Test-mode payments are blocked in production.", error_code: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION" },
          403,
        );
      }
      if (msg.includes("LIVE_PAYMENTS_FORBIDDEN_IN_NON_PRODUCTION") || msg.includes("LIVE_PLAN_FORBIDDEN_IN_NON_PRODUCTION")) {
        return jsonResponse(
          { error: "Live payments are forbidden in staging/development.", error_code: "LIVE_PAYMENTS_FORBIDDEN" },
          403,
        );
      }
      if (msg.includes("BETA_ALREADY_HAS_COMPLIMENTARY_PRO")) {
        return jsonResponse(
          {
            error: "Your account already has complimentary Closed Beta PRO access. No payment is required for PRO.",
            error_code: "BETA_ALREADY_HAS_COMPLIMENTARY_PRO",
          },
          409,
        );
      }
      if (msg.includes("PLAN_ALREADY_ACTIVE")) {
        return jsonResponse(
          {
            error: `Your account already has an active ${planCode} subscription.`,
            error_code: "PLAN_ALREADY_ACTIVE",
          },
          409,
        );
      }
      if (msg.includes("RENEWAL_RETRY_IN_PROGRESS")) {
        return jsonResponse(
          {
            error: `Your ${planCode} subscription is currently in Razorpay's automatic payment retry window. Use the Retry Payment / Update Method link on your Billing Dashboard instead of creating a duplicate subscription.`,
            error_code: "RENEWAL_RETRY_IN_PROGRESS",
          },
          409,
        );
      }
      if (msg.includes("DOWNGRADE_USE_CANCELLATION")) {
        return jsonResponse(
          {
            error: "Your BUSINESS plan is currently active. Cancel auto-renewal at period end before subscribing to a lower tier so you are never double-charged.",
            error_code: "DOWNGRADE_USE_CANCELLATION",
          },
          409,
        );
      }
      if (msg.includes("SUPERSEDED_CANCEL_PENDING")) {
        return jsonResponse(
          {
            error: "Finalizing cancellation of your previous Razorpay subscription to prevent duplicate billing. Click 'Sync Billing Status' and retry shortly.",
            error_code: "SUPERSEDED_CANCEL_PENDING",
          },
          409,
        );
      }
      if (msg.includes("CHECKOUT_ALREADY_IN_PROGRESS")) {
        return jsonResponse(
          {
            error: "A checkout session for this plan is already initializing. Please wait a moment and try again.",
            error_code: "CHECKOUT_ALREADY_IN_PROGRESS",
          },
          409,
        );
      }
      if (
        msg.includes("RAZORPAY_PLAN_NOT_CONFIGURED") ||
        msg.includes("INVALID_CONFIGURED_PROVIDER_PLAN_ID")
      ) {
        return jsonResponse(
          {
            error: "Subscription payment configuration is temporarily unavailable.",
            error_code: "RAZORPAY_PLAN_NOT_CONFIGURED",
          },
          503,
        );
      }
      if (
        msg.includes("INVALID_BILLING_OPERATION") ||
        msg.includes("INVALID_BILLING_MODE") ||
        msg.includes("INVALID_BILLING_ENVIRONMENT") ||
        msg.includes("INVALID_PROVIDER_PLAN_ID")
      ) {
        return jsonResponse(
          {
            error: "Billing configuration validation failed.",
            error_code: "BILLING_CONFIGURATION_ERROR",
          },
          503,
        );
      }
      if (msg.includes("PROVIDER_PLAN_MISMATCH")) {
        return jsonResponse(
          { error: "Configured Razorpay plan ID does not match the database plan mapping.", error_code: "PROVIDER_PLAN_MISMATCH" },
          400,
        );
      }
      return jsonResponse({ error: "Failed to initialize checkout reservation." }, 500);
    }

    const slot = slotRows[0] as {
      transaction_id: string;
      reused_existing: boolean;
      existing_subscription_id: string | null;
      amount_minor: number;
      currency_code: string;
    };

    const { data: reserved, error: reservedErr } = await admin.from("payment_transactions")
      .select("id,provider_plan_id,provider_subscription_id,amount_minor,status")
      .eq("id", slot.transaction_id).eq("owner_id", userId).eq("plan_code", planCode)
      .eq("billing_provider", "RAZORPAY").eq("is_test_mode", envCheck.isTestMode).maybeSingle();
    if (reservedErr || !reserved || reserved.provider_plan_id !== rzpPlanId ||
        reserved.amount_minor !== Number(planRow.price_monthly_minor) ||
        (slot.reused_existing ? reserved.status !== "CREATED" || reserved.provider_subscription_id !== slot.existing_subscription_id || !isValidRazorpaySubscriptionId(String(slot.existing_subscription_id || "")) : reserved.status !== "PENDING" || Boolean(reserved.provider_subscription_id))) {
      return jsonResponse({ error: "Checkout reservation identity or mode could not be verified.", error_code: "CHECKOUT_RESERVATION_MISMATCH" }, 409);
    }

    const { data: profile } = await admin
      .from("profiles")
      .select("display_name")
      .eq("id", userId)
      .maybeSingle();

    const checkoutDesc = envCheck.isTestMode
      ? `Digital Black Box ${planRow.display_name} (Test Mode)`
      : `Digital Black Box ${planRow.display_name} Subscription`;

    // Idempotent reuse of an existing fresh (<15m) CREATED Razorpay subscription
    if (slot.reused_existing && slot.existing_subscription_id) {
      return jsonResponse(
        {
          is_test_mode: envCheck.isTestMode,
          billing_mode: envCheck.mode,
          reused_existing: true,
          provider: "RAZORPAY",
          key_id: keyCheck.keyId,
          subscription_id: slot.existing_subscription_id,
          transaction_id: slot.transaction_id,
          plan_code: planCode,
          plan_name: planRow.display_name,
          amount_minor: Number(slot.amount_minor),
          currency: "INR",
          description: checkoutDesc,
          prefill: {
            name: String(profile?.display_name || "Operator"),
            email: userEmail,
          },
        },
        200,
      );
    }

    // Step 1B: Call Razorpay API only while holding the exclusive PENDING slot
    const rzpResp = await razorpayApiRequest(
      "POST",
      "/subscriptions",
      keyCheck.keyId,
      razorpayKeySecret.trim(),
      {
        plan_id: rzpPlanId,
        total_count: 12,
        quantity: 1,
        customer_notify: 0,
        notes: {
          owner_id: userId,
          plan_code: planCode,
          mode: envCheck.isTestMode ? "test_mode_phase6d" : "live_production",
          environment: envCheck.environment,
        },
      },
      envCheck.mode,
    );

    const rzpSubId = typeof rzpResp.data.id === "string" ? rzpResp.data.id.trim() : "";
    const returnedPlanId = String(rzpResp.data.plan_id || "").trim();

    if (!rzpResp.ok || !isValidRazorpaySubscriptionId(rzpSubId) || returnedPlanId !== rzpPlanId) {
      const rzpErr = (rzpResp.data.error as Record<string, unknown> | undefined) || {};
      const errDesc = String(rzpErr.description || `Unable to create Razorpay ${envCheck.mode} subscription.`);
      await admin.rpc("finalize_razorpay_checkout_slot", {
        p_transaction_id: slot.transaction_id,
        p_owner_id: userId,
        p_provider_subscription_id: null,
        p_failed: true,
        p_failure_code: String(rzpErr.code || "RAZORPAY_SUBSCRIPTION_CREATE_FAILED").slice(0, 80),
        p_failure_reason: errDesc.slice(0, 300),
        p_metadata: { http_status: rzpResp.status, billing_mode: envCheck.mode },
      });
      return jsonResponse(
        { error: errDesc, error_code: "RAZORPAY_SUBSCRIPTION_CREATE_FAILED" },
        rzpResp.retryable ? 503 : 502,
      );
    }

    // Step 1C: Finalize reservation -> CREATED with verified Razorpay subscription ID
    const { data: finRows, error: finErr } = await admin.rpc("finalize_razorpay_checkout_slot", {
      p_transaction_id: slot.transaction_id,
      p_owner_id: userId,
      p_provider_subscription_id: rzpSubId,
      p_failed: false,
      p_failure_code: "",
      p_failure_reason: "",
      p_metadata: {
        razorpay_plan_id: rzpPlanId,
        razorpay_status: String(rzpResp.data.status || "created"),
        billing_mode: envCheck.mode,
      },
    });

    if (finErr || !Array.isArray(finRows) || finRows.length === 0) {
      return jsonResponse({ error: "Failed to finalize checkout transaction." }, 500);
    }

    return jsonResponse(
      {
        is_test_mode: envCheck.isTestMode,
        billing_mode: envCheck.mode,
        reused_existing: false,
        provider: "RAZORPAY",
        key_id: keyCheck.keyId, // Public key ID only (never secret!)
        subscription_id: rzpSubId,
        transaction_id: slot.transaction_id,
        plan_code: planCode,
        plan_name: planRow.display_name,
        amount_minor: Number(slot.amount_minor),
        currency: "INR",
        description: checkoutDesc,
        prefill: {
          name: String(profile?.display_name || "Operator"),
          email: userEmail,
        },
      },
      201,
    );
  }

  // ---------------------------------------------------------------------------
  // Action 2: Cryptographically verify Razorpay Subscription Checkout signature
  //           AND confirm CAPTURED payment + PAID invoice + ACTIVE subscription
  //           + EXACT INR amount + plan + ownership directly with Razorpay API
  // ---------------------------------------------------------------------------
  if (action === "verify_payment") {
    const paymentId = String(body.razorpay_payment_id || "").trim();
    const subscriptionId = String(body.razorpay_subscription_id || "").trim();
    const signature = String(body.razorpay_signature || "").trim();

    if (
      !isValidRazorpayPaymentId(paymentId) ||
      !isValidRazorpaySubscriptionId(subscriptionId) ||
      !isValidHexSha256(signature)
    ) {
      return jsonResponse(
        {
          error: "Valid razorpay_payment_id, razorpay_subscription_id, and 64-char hex razorpay_signature are required.",
          error_code: "MISSING_OR_INVALID_VERIFICATION_FIELDS",
        },
        400,
      );
    }

    // 2A. Confirm this subscription checkout belongs to the authenticated user in our DB
    const { data: ownedTx, error: ownedErr } = await admin
      .from("payment_transactions")
      .select("id, owner_id, plan_code, provider_plan_id, provider_subscription_id, amount_minor, status")
      .eq("owner_id", userId)
      .eq("provider_subscription_id", subscriptionId)
      .eq("billing_provider", "RAZORPAY")
      .eq("is_test_mode", envCheck.isTestMode)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (ownedErr || !ownedTx || !ownedTx.provider_subscription_id) {
      return jsonResponse(
        { error: "Checkout transaction not found for this account.", error_code: "CHECKOUT_NOT_FOUND" },
        404,
      );
    }

    const { data: planRow, error: planErr } = await admin
      .from("subscription_plans")
      .select("plan_code, price_monthly_minor, razorpay_test_plan_id, razorpay_live_plan_id, is_active")
      .eq("plan_code", ownedTx.plan_code)
      .eq("is_active", true)
      .maybeSingle();

    if (planErr || !planRow || Number(planRow.price_monthly_minor) <= 0) {
      return jsonResponse({ error: "Associated subscription plan is unavailable." }, 404);
    }

    const expectedRzpPlanId = resolveRazorpayPlanIdForMode(
      ownedTx.plan_code,
      envCheck.mode,
      planRow.razorpay_test_plan_id,
      planRow.razorpay_live_plan_id,
    );
    if (!isValidRazorpayPlanId(expectedRzpPlanId)) {
      return jsonResponse(
        { error: "Configured Razorpay plan ID missing for verification.", error_code: "RAZORPAY_PLAN_NOT_CONFIGURED" },
        503,
      );
    }
    if (ownedTx.provider_plan_id && ownedTx.provider_plan_id !== expectedRzpPlanId) {
      return jsonResponse(
        { error: "Stored checkout plan mismatch.", error_code: "PROVIDER_PLAN_MISMATCH" },
        403,
      );
    }

    // 2B. Constant-time HMAC-SHA256 verification using official subscription signature format
    //     bound strictly to the SERVER-STORED `ownedTx.provider_subscription_id`!
    const sigValid = await verifyRazorpaySubscriptionSignature(
      paymentId,
      String(ownedTx.provider_subscription_id),
      signature,
      razorpayKeySecret.trim(),
    );

    if (!sigValid) {
      // Unverified payment attempts must not mutate financial records.
      // Await authoritative provider reconciliation.
      return jsonResponse(
        {
          error: "Payment signature verification failed. Subscription was not activated.",
          error_code: "INVALID_PAYMENT_SIGNATURE",
        },
        403,
      );
    }

    // 2C. Authoritative multi-object live Razorpay REST API verification
    const chargeCheck = await verifyCapturedSubscriptionChargeWithRazorpay(
      keyCheck.keyId,
      razorpayKeySecret.trim(),
      {
        paymentId,
        subscriptionId: String(ownedTx.provider_subscription_id),
        expectedPlanId: expectedRzpPlanId,
        expectedAmountMinor: Number(planRow.price_monthly_minor),
        expectedOwnerId: userId,
        expectedPlanCode: ownedTx.plan_code,
        expectedMode: envCheck.mode,
      },
    );

    if (!chargeCheck.ok) {
      if (chargeCheck.retryable) {
        return jsonResponse(
          {
            error: chargeCheck.error,
            error_code: chargeCheck.errorCode,
          },
          503,
        );
      }

      // Unverified payment attempts must not mutate financial records.
      // Await authoritative provider reconciliation.
      return jsonResponse(
        {
          error: chargeCheck.error,
          error_code: chargeCheck.errorCode,
          payment_status: chargeCheck.paymentStatus,
          subscription_status: chargeCheck.subscriptionStatus,
          invoice_status: chargeCheck.invoiceStatus,
        },
        chargeCheck.status,
      );
    }

    // 2D. Atomically persist verified payment + invoice + activate/upgrade plan + write audit & notification
    const { data: actRows, error: actErr } = await admin.rpc(
      "apply_razorpay_verified_charge_v2",
      {
        p_owner_id: userId,
        p_plan_code: ownedTx.plan_code,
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
        p_actor_id: "billing-checkout",
        p_metadata: {
          payment_status: chargeCheck.paymentStatus,
          subscription_status: chargeCheck.subscriptionStatus,
          invoice_status: chargeCheck.invoiceStatus,
          method: chargeCheck.method,
          paid_count: chargeCheck.paidCount,
          billing_mode: envCheck.mode,
        },
      },
    );

    if (actErr || !Array.isArray(actRows) || actRows.length === 0) {
      const msg = actErr?.message || "";
      if (msg.includes("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")) {
        return jsonResponse(
          { error: "Test-mode payments are blocked in production.", error_code: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION" },
          403,
        );
      }
      if (msg.includes("PAYMENT_REPLAY_DETECTED") || msg.includes("INVOICE_REPLAY_DETECTED")) {
        return jsonResponse(
          { error: "This payment or invoice has already been claimed.", error_code: "PAYMENT_REPLAY_DETECTED" },
          409,
        );
      }
      if (msg.includes("EXACT_AMOUNT_MISMATCH")) {
        return jsonResponse(
          { error: "Payment amount did not match the plan price.", error_code: "EXACT_AMOUNT_MISMATCH" },
          402,
        );
      }
      return jsonResponse(
        { error: "Verified payment could not be finalized. Please contact support.", error_code: "ACTIVATION_FAILED" },
        500,
      );
    }

    const act = actRows[0] as {
      transaction_id: string;
      plan_code: string;
      subscription_status: string;
      payment_status: string;
      already_processed: boolean;
      transaction_kind?: string;
      superseded_subscription_id?: string | null;
      renewal_count?: number;
    };

    // 2E. Zero-double-charge guarantee: if this verified charge upgraded/replaced an existing
    //     Razorpay subscription (e.g., PRO -> BUSINESS), immediately cancel the superseded subscription!
    let supersededCanceled = false;
    const supersededSubId = String(act.superseded_subscription_id || "").trim();
    if (isValidRazorpaySubscriptionId(supersededSubId)) {
      const supRes = await cancelVerifiedSuperseded(admin, keyCheck.keyId, razorpayKeySecret, userId, supersededSubId, envCheck.mode);
      supersededCanceled = supRes.ok;
    }

    return jsonResponse({
      verified: true,
      is_test_mode: envCheck.isTestMode,
      billing_mode: envCheck.mode,
      transaction_id: act.transaction_id,
      plan_code: act.plan_code,
      subscription_status: act.subscription_status,
      payment_status: act.payment_status,
      transaction_kind: act.transaction_kind || "INITIAL",
      provider_payment_id: chargeCheck.paymentId,
      provider_invoice_id: chargeCheck.invoiceId,
      provider_subscription_id: chargeCheck.subscriptionId,
      next_billing_at: chargeCheck.nextBillingAtIso,
      renewal_count: Number(act.renewal_count || 0),
      superseded_subscription_canceled: supersededCanceled,
      superseded_cancel_status: supersededSubId
        ? supersededCanceled
          ? "CANCELED"
          : "RETRY_PENDING"
        : "NONE",
      already_processed: Boolean(act.already_processed),
    });
  }

  // ---------------------------------------------------------------------------
  // Action 3: Record client-reported Checkout payment failure (never activates!)
  // ---------------------------------------------------------------------------
  if (action === "record_failure") {
    const subscriptionId = String(body.razorpay_subscription_id || "").trim();
    if (!isValidRazorpaySubscriptionId(subscriptionId)) {
      return jsonResponse({ error: "Valid razorpay_subscription_id is required." }, 400);
    }

    const { data: ownedTx } = await admin
      .from("payment_transactions")
      .select("id, status")
      .eq("owner_id", userId)
      .eq("provider_subscription_id", subscriptionId)
      .eq("billing_provider", "RAZORPAY")
      .eq("is_test_mode", envCheck.isTestMode)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    if (!ownedTx) {
      return jsonResponse({ error: "Checkout transaction not found for this account." }, 404);
    }

    return jsonResponse({
      recorded: false,
      transaction_id: ownedTx.id,
      payment_status: ownedTx.status,
      verification_pending: true,
      subscription_unchanged: true,
    });
  }

  return jsonResponse({ error: `Unsupported action: ${action}` }, 400);
});
