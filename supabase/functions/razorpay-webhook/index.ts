// Digital Black Box — Razorpay Test-Mode Webhook Receiver Edge Function
// verify_jwt = false (Razorpay servers authenticate via X-Razorpay-Signature HMAC-SHA256).
// Hardened Phase 6B security guarantees:
//   * Fail-closed production guard: BLOCKS test webhooks in production (`BILLING_ENVIRONMENT` + DB config).
//   * Reads bounded raw UTF-8 body bytes BEFORE JSON parsing for exact HMAC-SHA256 verification.
//   * Rejects missing/invalid X-Razorpay-Signature with HTTP 401.
//   * NEVER activates paid plans from `subscription.authenticated` or `subscription.activated`!
//   * On `subscription.charged` / `payment.captured`: independently verifies CAPTURED payment +
//     PAID invoice + ACTIVE subscription + EXACT INR price + Razorpay plan_id + `notes.owner_id`
//     against Razorpay's live REST API! Returns HTTP 503 on transient Razorpay API outages so
//     Razorpay retries automatically without dropping revenue or leaving permanent FAILED events.
//   * Atomic duplicate-event deduplication + out-of-order timestamp watermark protection.
//   * Preserves complimentary `BETA_GRANDFATHERED` PRO access & never deletes customer data.

import {
  assertNonProductionTestBillingEnv,
  assertRazorpayTestModeKey,
  cancelRazorpaySubscription,
  epochSecondsToIsoOrNull,
  isValidRazorpayInvoiceId,
  isValidRazorpayPaymentId,
  isValidRazorpayPlanId,
  isValidRazorpaySubscriptionId,
  razorpayApiRequest,
  resolveRazorpayPlanId,
  sanitizeRazorpayHostedUrl,
  verifyCapturedSubscriptionChargeWithRazorpay,
  verifyRazorpayWebhookSignature,
} from "../_shared/razorpay.ts";
import { jsonResponse, MAX_PAYLOAD_BYTES, sha256Hex } from "../_shared/security.ts";
import { initAdminContext, normalizeEnvSecret } from "../_shared/supabase.ts";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CHARGE_ACTIVATION_EVENTS = new Set([
  "subscription.charged",
  "payment.captured",
  "invoice.paid",
]);
const NEVER_ACTIVATE_MANDATE_EVENTS = new Set([
  "subscription.authenticated",
  "subscription.activated",
]);
const FAILURE_LIFECYCLE_EVENTS = new Set([
  "payment.failed",
  "invoice.payment_failed",
  "subscription.pending",
  "subscription.halted",
]);

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  // 1. Fail-closed Production & Test-Mode Gate
  const envCheck = assertNonProductionTestBillingEnv();
  if (!envCheck.ok) {
    return jsonResponse({ error: envCheck.error, error_code: envCheck.errorCode }, envCheck.status);
  }

  const ctx = initAdminContext();
  const webhookSecret = normalizeEnvSecret(Deno.env.get("RAZORPAY_WEBHOOK_SECRET"));
  const razorpayKeyId = Deno.env.get("RAZORPAY_KEY_ID");
  const razorpayKeySecret = normalizeEnvSecret(Deno.env.get("RAZORPAY_KEY_SECRET"));

  if (!ctx.ok || !webhookSecret || webhookSecret.length < 12) {
    return jsonResponse({ error: "Webhook server configuration incomplete." }, 500);
  }
  const { admin } = ctx;

  // 2. Read bounded raw body bytes BEFORE JSON parsing
  const contentLength = req.headers.get("content-length");
  if (contentLength && Number(contentLength) > MAX_PAYLOAD_BYTES) {
    return jsonResponse({ error: "Webhook payload exceeds maximum allowed size." }, 413);
  }
  const rawBody = await req.text();
  const rawBytes = new TextEncoder().encode(rawBody).byteLength;
  if (rawBytes === 0 || rawBytes > MAX_PAYLOAD_BYTES) {
    return jsonResponse({ error: "Invalid webhook payload size." }, rawBytes === 0 ? 400 : 413);
  }

  // 3. Verify X-Razorpay-Signature in constant time BEFORE inspecting Razorpay API keys
  //    so unauthenticated callers ALWAYS receive 401 and never learn internal key config state.
  const providedSig = (req.headers.get("X-Razorpay-Signature") || "").trim();
  const sigOk = await verifyRazorpayWebhookSignature(rawBody, providedSig, webhookSecret);
  if (!sigOk) {
    return jsonResponse(
      { error: "Invalid Razorpay webhook signature.", error_code: "INVALID_WEBHOOK_SIGNATURE" },
      401,
    );
  }

  // 4. Validate Razorpay test-mode API credentials after webhook signature authentication
  const keyCheck = assertRazorpayTestModeKey(razorpayKeyId);
  if (!keyCheck.ok) {
    return jsonResponse({ error: keyCheck.error, error_code: keyCheck.errorCode }, keyCheck.status);
  }
  if (!razorpayKeySecret || razorpayKeySecret.length < 12) {
    return jsonResponse(
      { error: "Razorpay test-mode secret is not configured.", error_code: "PAYMENTS_NOT_CONFIGURED" },
      503,
    );
  }

  // 4. Parse verified JSON payload
  let eventBody: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawBody);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse({ error: "Invalid JSON webhook object." }, 400);
    }
    eventBody = parsed as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Malformed JSON webhook body." }, 400);
  }

  const eventType = String(eventBody.event || "").trim().toLowerCase();
  if (!eventType) {
    return jsonResponse({ error: "Missing webhook event type." }, 400);
  }

  const payloadSha = await sha256Hex(rawBody);
  const headerEventId = (req.headers.get("X-Razorpay-Event-Id") || "").trim();
  const providerEventId = (headerEventId || `rzp_sha_${payloadSha.slice(0, 40)}`).slice(0, 160);
  const eventCreatedAtIso = epochSecondsToIsoOrNull(eventBody.created_at);

  const payloadObj = (eventBody.payload as Record<string, unknown> | undefined) || {};
  const subEntity =
    ((payloadObj.subscription as Record<string, unknown> | undefined)?.entity as
      | Record<string, unknown>
      | undefined) || {};
  const payEntity =
    ((payloadObj.payment as Record<string, unknown> | undefined)?.entity as
      | Record<string, unknown>
      | undefined) || {};
  const invEntity =
    ((payloadObj.invoice as Record<string, unknown> | undefined)?.entity as
      | Record<string, unknown>
      | undefined) || {};

  // Reject any webhook payload claiming live/production mode
  const subNotes = (subEntity.notes as Record<string, unknown> | undefined) || {};
  const payNotes = (payEntity.notes as Record<string, unknown> | undefined) || {};
  const notesMode = String(subNotes.mode || payNotes.mode || "").trim().toLowerCase();
  const notesEnv = String(subNotes.environment || payNotes.environment || "").trim().toLowerCase();
  if (notesMode === "live" || notesMode === "production_live" || notesEnv === "production") {
    return jsonResponse(
      { error: "Live/production payment webhooks are forbidden in Phase 6B.", error_code: "LIVE_PAYMENTS_FORBIDDEN" },
      403,
    );
  }

  const rawSubId = String(subEntity.id || invEntity.subscription_id || payEntity.subscription_id || "").trim();
  const rawPayId = String(payEntity.id || invEntity.payment_id || "").trim();
  const rawInvId = String(invEntity.id || payEntity.invoice_id || "").trim();
  const rawPlanId = String(subEntity.plan_id || "").trim();

  let providerSubscriptionId = isValidRazorpaySubscriptionId(rawSubId) ? rawSubId : null;
  let providerPaymentId = isValidRazorpayPaymentId(rawPayId) ? rawPayId : null;
  let providerInvoiceId = isValidRazorpayInvoiceId(rawInvId) ? rawInvId : null;
  let providerPlanId = isValidRazorpayPlanId(rawPlanId) ? rawPlanId : null;

  const ownerIdCandidate = String(subNotes.owner_id || payNotes.owner_id || "").trim();
  let ownerIdResolved = UUID_RE.test(ownerIdCandidate) ? ownerIdCandidate : null;
  let planCodeResolved =
    String(subNotes.plan_code || payNotes.plan_code || "").trim().toUpperCase() || null;
  let amountMinor = Number(payEntity.amount || invEntity.amount_paid || 0);
  let currencyCode = String(payEntity.currency || invEntity.currency || "INR").trim().toUpperCase();
  let currentStartIso = epochSecondsToIsoOrNull(subEntity.current_start);
  let currentEndIso = epochSecondsToIsoOrNull(subEntity.current_end);
  const paymentEntityCreatedIso = epochSecondsToIsoOrNull(payEntity.created_at);
  let effectiveEventAtIso =
    (eventType === "payment.failed" || eventType === "invoice.payment_failed") && paymentEntityCreatedIso
      ? paymentEntityCreatedIso
      : eventCreatedAtIso;

  const failureCode = String(payEntity.error_code || "").trim().slice(0, 80);
  const failureReason = String(
    payEntity.error_description || payEntity.error_reason || "",
  )
    .trim()
    .slice(0, 300);

  // 5. Independent Live Razorpay API Verification for Charge/Capture Events ONLY!
  //    CRITICAL: `subscription.authenticated` & `subscription.activated` NEVER verify/activate here.
  let providerStatusVerified = false;
  const extraMetadata: Record<string, unknown> = {
    payment_status: String(payEntity.status || ""),
    subscription_status: String(subEntity.status || ""),
    invoice_status: String(invEntity.status || ""),
    account_id: String(eventBody.account_id || ""),
  };

  const payloadShortUrl = sanitizeRazorpayHostedUrl(invEntity.short_url || subEntity.short_url);
  if (payloadShortUrl) {
    extraMetadata.short_url = payloadShortUrl;
  }
  const payloadNextBillingIso = epochSecondsToIsoOrNull(subEntity.charge_at);
  if (payloadNextBillingIso) {
    extraMetadata.next_billing_at = payloadNextBillingIso;
  }

  // On standalone `payment.captured`, `payment.failed`, or `invoice.payment_failed` webhooks,
  // `subscription_id` & hosted `short_url` may reside on the invoice object
  if (
    !providerSubscriptionId &&
    providerInvoiceId &&
    (CHARGE_ACTIVATION_EVENTS.has(eventType) || eventType === "payment.failed" || eventType === "invoice.payment_failed")
  ) {
    const invLookup = await razorpayApiRequest(
      "GET",
      `/invoices/${encodeURIComponent(providerInvoiceId)}`,
      keyCheck.keyId,
      razorpayKeySecret,
    );
    if (!invLookup.ok && invLookup.retryable && CHARGE_ACTIVATION_EVENTS.has(eventType)) {
      return jsonResponse(
        {
          error: "Razorpay invoice lookup temporarily unavailable.",
          error_code: "PROVIDER_VERIFICATION_UNAVAILABLE",
          retryable: true,
        },
        503,
      );
    }
    if (invLookup.ok) {
      const discoveredSub = String(invLookup.data.subscription_id || "").trim();
      if (isValidRazorpaySubscriptionId(discoveredSub)) {
        providerSubscriptionId = discoveredSub;
      }
      const discoveredShortUrl = sanitizeRazorpayHostedUrl(invLookup.data.short_url);
      if (discoveredShortUrl && !extraMetadata.short_url) {
        extraMetadata.short_url = discoveredShortUrl;
      }
    }
  }

  // On failed renewal lifecycle events (`subscription.pending` / `subscription.halted`), fetch hosted retry `short_url`
  if (FAILURE_LIFECYCLE_EVENTS.has(eventType) && !extraMetadata.short_url && providerSubscriptionId) {
    const subLookup = await razorpayApiRequest(
      "GET",
      `/subscriptions/${encodeURIComponent(providerSubscriptionId)}`,
      keyCheck.keyId,
      razorpayKeySecret,
    );
    if (subLookup.ok) {
      const subShortUrl = sanitizeRazorpayHostedUrl(subLookup.data.short_url);
      if (subShortUrl) {
        extraMetadata.short_url = subShortUrl;
      }
      const subChargeAt = epochSecondsToIsoOrNull(subLookup.data.charge_at);
      if (subChargeAt && !extraMetadata.next_billing_at) {
        extraMetadata.next_billing_at = subChargeAt;
      }
    }
  }

  if (CHARGE_ACTIVATION_EVENTS.has(eventType) && !NEVER_ACTIVATE_MANDATE_EVENTS.has(eventType)) {
    // Resolve authoritative owner & plan from our DB first (server binding beats webhook notes!)
    if (providerSubscriptionId) {
      const { data: txRow } = await admin
        .from("payment_transactions")
        .select("owner_id, plan_code, provider_plan_id")
        .eq("provider_subscription_id", providerSubscriptionId)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();

      if (txRow) {
        ownerIdResolved = txRow.owner_id;
        if (txRow.plan_code === "PRO" || txRow.plan_code === "BUSINESS") {
          planCodeResolved = txRow.plan_code;
        }
        if (txRow.provider_plan_id && !providerPlanId) {
          providerPlanId = txRow.provider_plan_id;
        }
      } else {
        const { data: subRow } = await admin
          .from("user_subscriptions")
          .select("owner_id, plan_code")
          .or(`external_subscription_id.eq.${providerSubscriptionId},superseded_subscription_id.eq.${providerSubscriptionId}`)
          .limit(1)
          .maybeSingle();
        if (subRow) {
          ownerIdResolved = subRow.owner_id;
          if (subRow.plan_code === "PRO" || subRow.plan_code === "BUSINESS") {
            planCodeResolved = subRow.plan_code;
          }
        }
      }
    }

    if (
      ownerIdResolved &&
      (planCodeResolved === "PRO" || planCodeResolved === "BUSINESS") &&
      providerSubscriptionId &&
      providerPaymentId
    ) {
      const { data: planRow } = await admin
        .from("subscription_plans")
        .select("plan_code, price_monthly_minor, razorpay_test_plan_id, is_active")
        .eq("plan_code", planCodeResolved)
        .eq("is_active", true)
        .maybeSingle();

      const expectedRzpPlanId = planRow
        ? resolveRazorpayPlanId(planCodeResolved, planRow.razorpay_test_plan_id)
        : "";

      if (planRow && Number(planRow.price_monthly_minor) > 0 && isValidRazorpayPlanId(expectedRzpPlanId)) {
        const chargeCheck = await verifyCapturedSubscriptionChargeWithRazorpay(
          keyCheck.keyId,
          razorpayKeySecret.trim(),
          {
            paymentId: providerPaymentId,
            subscriptionId: providerSubscriptionId,
            invoiceIdHint: providerInvoiceId,
            expectedPlanId: expectedRzpPlanId,
            expectedAmountMinor: Number(planRow.price_monthly_minor),
            expectedOwnerId: ownerIdResolved,
            expectedPlanCode: planCodeResolved,
            allowCompletedSubscription: true,
          },
        );

        if (!chargeCheck.ok) {
          if (chargeCheck.retryable) {
            // Return HTTP 503 WITHOUT consuming the webhook event ID so Razorpay retries cleanly!
            return jsonResponse(
              {
                error: chargeCheck.error,
                error_code: chargeCheck.errorCode,
                retryable: true,
              },
              503,
            );
          }
          extraMetadata.verification_rejected_code = chargeCheck.errorCode;
          extraMetadata.verification_rejected_reason = chargeCheck.error.slice(0, 200);
          providerStatusVerified = false;
        } else {
          providerStatusVerified = true;
          providerPlanId = chargeCheck.planId;
          providerSubscriptionId = chargeCheck.subscriptionId;
          providerInvoiceId = chargeCheck.invoiceId;
          providerPaymentId = chargeCheck.paymentId;
          amountMinor = chargeCheck.amountMinor;
          currencyCode = "INR";
          currentStartIso = chargeCheck.currentStartIso || currentStartIso;
          currentEndIso = chargeCheck.currentEndIso || currentEndIso;
          // Authoritative payment capture timestamp beats delayed webhook delivery timestamp!
          effectiveEventAtIso = chargeCheck.paymentCreatedAtIso || effectiveEventAtIso;
          extraMetadata.verified_via_api = true;
          extraMetadata.method = chargeCheck.method;
          extraMetadata.provider_status = chargeCheck.subscriptionStatus.toUpperCase();
          extraMetadata.paid_count = chargeCheck.paidCount;
          if (chargeCheck.nextBillingAtIso) {
            extraMetadata.next_billing_at = chargeCheck.nextBillingAtIso;
          }
          if (chargeCheck.invoiceShortUrl) {
            extraMetadata.invoice_short_url = chargeCheck.invoiceShortUrl;
          }
        }
      }
    }
  }

  // 6. Process atomically with duplicate-event & out-of-order protection inside Postgres RPC
  const { data: rows, error: rpcErr } = await admin.rpc("process_razorpay_webhook_event", {
    p_provider_event_id: providerEventId,
    p_event_type: eventType,
    p_payload_sha256: payloadSha,
    p_event_created_at: effectiveEventAtIso,
    p_owner_id: ownerIdResolved,
    p_plan_code: planCodeResolved,
    p_provider_plan_id: providerPlanId,
    p_provider_subscription_id: providerSubscriptionId,
    p_provider_invoice_id: providerInvoiceId,
    p_provider_payment_id: providerPaymentId,
    p_amount_minor: Number.isFinite(amountMinor) ? Math.max(0, Math.trunc(amountMinor)) : 0,
    p_currency_code: currencyCode || "INR",
    p_provider_status_verified: providerStatusVerified,
    p_current_period_start: currentStartIso,
    p_current_period_end: currentEndIso,
    p_failure_code: failureCode,
    p_failure_reason: failureReason,
    p_metadata: extraMetadata,
  });

  if (rpcErr || !Array.isArray(rows) || rows.length === 0) {
    const msg = rpcErr?.message || "";
    if (msg.includes("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")) {
      return jsonResponse(
        { error: "Test-mode webhooks are blocked in production.", error_code: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION" },
        403,
      );
    }
    if (msg.includes("PAYMENT_REPLAY_DETECTED") || msg.includes("INVOICE_REPLAY_DETECTED")) {
      return jsonResponse(
        { error: "Replayed payment or invoice rejected.", error_code: "PAYMENT_REPLAY_DETECTED" },
        409,
      );
    }
    // Return 503 on unexpected transient DB failure so Razorpay retries safely
    return jsonResponse(
      { error: "Transient webhook processing failure; safe to retry.", error_code: "WEBHOOK_PROCESSING_FAILED" },
      503,
    );
  }

  const result = rows[0] as {
    webhook_event_id: string;
    was_duplicate: boolean;
    processing_status: string;
    processing_note: string;
  };

  // Zero-double-charge guarantee on webhook-driven PRO -> BUSINESS upgrades:
  // if `apply_razorpay_verified_charge_v2` recorded a pending superseded subscription, cancel it now!
  if (
    !result.was_duplicate &&
    CHARGE_ACTIVATION_EVENTS.has(eventType) &&
    providerStatusVerified &&
    ownerIdResolved
  ) {
    const { data: supRow } = await admin
      .from("user_subscriptions")
      .select("superseded_subscription_id, superseded_cancel_status")
      .eq("owner_id", ownerIdResolved)
      .maybeSingle();

    const supId = String(supRow?.superseded_subscription_id || "").trim();
    if (
      isValidRazorpaySubscriptionId(supId) &&
      (supRow?.superseded_cancel_status === "PENDING" || supRow?.superseded_cancel_status === "RETRY_PENDING")
    ) {
      const supRes = await cancelRazorpaySubscription(keyCheck.keyId, razorpayKeySecret, supId, false);
      await admin.rpc("mark_superseded_subscription_canceled", {
        p_owner_id: ownerIdResolved,
        p_superseded_subscription_id: supId,
        p_canceled: supRes.ok,
        p_note: supRes.ok ? "Canceled automatically after verified webhook upgrade" : supRes.error,
      });
    }
  }

  return jsonResponse({
    received: true,
    is_test_mode: true,
    provider_event_id: providerEventId,
    webhook_event_id: result.webhook_event_id,
    duplicate: Boolean(result.was_duplicate),
    status: result.was_duplicate ? "duplicate_ignored" : result.processing_status.toLowerCase(),
    note: result.processing_note,
  });
});
