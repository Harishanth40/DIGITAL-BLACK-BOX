// Shared Razorpay Test-Mode Verification & REST API helpers for Digital Black Box Edge Functions.
// Pure Web-Crypto + Fetch TypeScript (Deno & Node 24 compatible; zero external URL imports).
// Hardened Phase 6B security invariants:
//   * Fail-closed production guard: test payments REQUIRE BOTH
//     `RAZORPAY_TEST_MODE_ENABLED=true` AND `BILLING_ENVIRONMENT` in ("staging", "development").
//   * Strictly enforces TEST MODE ONLY (`rzp_test_<alphanumeric>`); case-insensitively
//     hard-rejects `rzp_live_*` keys (`403 LIVE_PAYMENTS_FORBIDDEN`).
//   * Sanitizes accidental wrapping quotes / BOM / whitespace in Edge Function secrets
//     without weakening format or live-key validation and without ever echoing secret material.
//   * Verifies Razorpay official subscription signature:
//     HMAC_SHA256(razorpay_payment_id + "|" + server_stored_subscription_id, RAZORPAY_KEY_SECRET).
//   * Verifies CAPTURED payment + PAID invoice + ACTIVE subscription + EXACT INR plan amount +
//     matching Razorpay plan_id + non-empty matching `notes.owner_id` directly against Razorpay API.

import { normalizeEnvSecret, type EnvReader } from "./supabase_keys.ts";

const RAZORPAY_API_BASE = "https://api.razorpay.com/v1";
const ALLOWED_TEST_ENVIRONMENTS = new Set(["staging", "development"]);

export type BillingMode = "live" | "test";
export type BillingOperation = "new_checkout" | "lifecycle" | "webhook";

// Official Razorpay Key ID formats (test vs live strictly segregated!)
const RZP_TEST_KEY_ID_RE = /^rzp_test_[A-Za-z0-9]{8,48}$/;
const RZP_LIVE_KEY_ID_RE = /^rzp_live_[A-Za-z0-9]{8,48}$/;
const RZP_PAYMENT_ID_RE = /^pay_[A-Za-z0-9]{6,64}$/;
const RZP_SUBSCRIPTION_ID_RE = /^sub_[A-Za-z0-9]{6,64}$/;
const RZP_INVOICE_ID_RE = /^inv_[A-Za-z0-9]{6,64}$/;
const RZP_PLAN_ID_RE = /^plan_[A-Za-z0-9]{6,64}$/;
const RZP_REFUND_ID_RE = /^rfnd_[A-Za-z0-9]{6,64}$/;
const RZP_DISPUTE_ID_RE = /^disp_[A-Za-z0-9]{6,64}$/;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;
const RZP_HOSTED_URL_RE = /^https:\/\/(rzp\.io|api\.razorpay\.com|pages\.razorpay\.com)\/[^\s"'<>]{1,460}$/;

export function sanitizeRazorpayHostedUrl(raw: unknown): string | null {
  const clean = normalizeEnvSecret(typeof raw === "string" ? raw : "");
  if (!clean || clean.length > 512) {
    return null;
  }
  return RZP_HOSTED_URL_RE.test(clean) ? clean : null;
}

function defaultEnv(): EnvReader {
  return Deno.env;
}

export function isTruthyEnv(raw: string | undefined): boolean {
  const val = normalizeEnvSecret(raw).toLowerCase();
  return val === "1" || val === "true" || val === "yes" || val === "on";
}

export function isValidRazorpayPaymentId(v: string): boolean {
  return RZP_PAYMENT_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidRazorpaySubscriptionId(v: string): boolean {
  return RZP_SUBSCRIPTION_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidRazorpayInvoiceId(v: string): boolean {
  return RZP_INVOICE_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidRazorpayPlanId(v: string): boolean {
  return RZP_PLAN_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidRazorpayRefundId(v: string): boolean {
  return RZP_REFUND_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidRazorpayDisputeId(v: string): boolean {
  return RZP_DISPUTE_ID_RE.test(normalizeEnvSecret(v));
}

export function isValidHexSha256(v: string): boolean {
  return HEX_SHA256_RE.test(normalizeEnvSecret(v));
}

/**
 * Dual-mode fail-closed billing environment & emergency kill-switch guard (Phase 6D).
 * - Production (`BILLING_ENVIRONMENT=production` or unset):
 *     * Permanently rejects test-mode payments (`403 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION`).
 *     * Live payments stay DISABLED (`503 LIVE_PAYMENTS_DISABLED`) unless `RAZORPAY_LIVE_MODE_ENABLED=true`.
 * - Staging / Development (`BILLING_ENVIRONMENT` in "staging", "development"):
 *     * Permanently rejects live payments (`403 LIVE_PAYMENTS_FORBIDDEN`).
 *     * Requires `RAZORPAY_TEST_MODE_ENABLED=true`.
 * - Emergency Kill Switch (`BILLING_EMERGENCY_KILL_SWITCH=true`):
 *     * Blocks ONLY `operation === "new_checkout"` (`503 BILLING_CHECKOUT_PAUSED`).
 *     * NEVER blocks existing subscription cancellation, reconciliation, renewals, refunds, or disputes!
 */
export function assertBillingRuntimeEnv(
  operation: BillingOperation = "lifecycle",
  env: EnvReader = defaultEnv(),
):
  | { ok: true; environment: string; mode: BillingMode; isTestMode: boolean }
  | { ok: false; status: number; error: string; errorCode: string } {
  const envName = (normalizeEnvSecret(env.get("BILLING_ENVIRONMENT")) || "production")
    .toLowerCase();
  const liveEnabled = isTruthyEnv(env.get("RAZORPAY_LIVE_MODE_ENABLED"));
  const testEnabled = isTruthyEnv(env.get("RAZORPAY_TEST_MODE_ENABLED"));
  const killSwitch = isTruthyEnv(env.get("BILLING_EMERGENCY_KILL_SWITCH"));

  if (envName === "production") {
    if (testEnabled) {
      return {
        ok: false,
        status: 403,
        error: "Test-mode payments are strictly blocked in production environments.",
        errorCode: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION",
      };
    }
    if (!liveEnabled) {
      return {
        ok: false,
        status: 503,
        error: "Live Razorpay payments are currently disabled in production.",
        errorCode: "LIVE_PAYMENTS_DISABLED",
      };
    }
    if (operation === "new_checkout" && killSwitch) {
      return {
        ok: false,
        status: 503,
        error: "New subscription purchases are temporarily paused for maintenance. Existing subscriptions, cancellations, and refunds remain unaffected.",
        errorCode: "BILLING_CHECKOUT_PAUSED",
      };
    }
    return { ok: true, environment: "production", mode: "live", isTestMode: false };
  }

  if (ALLOWED_TEST_ENVIRONMENTS.has(envName)) {
    if (liveEnabled) {
      return {
        ok: false,
        status: 403,
        error: "Live Razorpay payments are strictly forbidden in staging/development environments.",
        errorCode: "LIVE_PAYMENTS_FORBIDDEN",
      };
    }
    if (!testEnabled) {
      return {
        ok: false,
        status: 503,
        error: "Razorpay test-mode billing is disabled in this environment.",
        errorCode: "PAYMENTS_DISABLED",
      };
    }
    if (operation === "new_checkout" && killSwitch) {
      return {
        ok: false,
        status: 503,
        error: "New subscription checkouts are temporarily paused by emergency kill switch.",
        errorCode: "BILLING_CHECKOUT_PAUSED",
      };
    }
    return { ok: true, environment: envName, mode: "test", isTestMode: true };
  }

  return {
    ok: false,
    status: 403,
    error: "Unknown billing environment rejected (fail-closed).",
    errorCode: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION",
  };
}

/**
 * Multi-layer fail-closed production environment guard.
 * Test payments can NEVER run unless BOTH:
 *   1. RAZORPAY_TEST_MODE_ENABLED=true
 *   2. BILLING_ENVIRONMENT is explicitly "staging" or "development" (defaults to "production"!)
 */
export function assertNonProductionTestBillingEnv(
  env: EnvReader = defaultEnv(),
):
  | { ok: true; environment: string }
  | { ok: false; status: number; error: string; errorCode: string } {
  const envName = (normalizeEnvSecret(env.get("BILLING_ENVIRONMENT")) || "production")
    .toLowerCase();

  if (!ALLOWED_TEST_ENVIRONMENTS.has(envName)) {
    return {
      ok: false,
      status: 403,
      error: "Test-mode payments are strictly blocked in production environments.",
      errorCode: "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION",
    };
  }

  if (!isTruthyEnv(env.get("RAZORPAY_TEST_MODE_ENABLED"))) {
    return {
      ok: false,
      status: 503,
      error: "Razorpay test-mode billing is disabled in this environment.",
      errorCode: "PAYMENTS_DISABLED",
    };
  }

  return { ok: true, environment: envName };
}

/**
 * Validates Razorpay Test Mode Key ID (`rzp_test_<alphanumeric>`).
 * - Strips accidental whitespace, BOM/zero-width chars, or one matching pair of wrapping quotes.
 * - Case-insensitively hard-rejects ANY live key (`rzp_live_*`) with 403 LIVE_PAYMENTS_FORBIDDEN.
 * - Strictly validates `^rzp_test_[A-Za-z0-9]{8,48}$` (matches official Razorpay Test Mode Key IDs
 *   such as `rzp_test_1DP5mmOlF5G5ag` while rejecting swapped Key Secrets or placeholder values).
 * - Never echoes the key value in error messages.
 */
export function assertRazorpayKeyForMode(
  keyId: string | undefined,
  mode: BillingMode,
):
  | { ok: true; keyId: string; mode: BillingMode }
  | { ok: false; status: number; error: string; errorCode: string } {
  const clean = normalizeEnvSecret(keyId);
  if (!clean) {
    return {
      ok: false,
      status: 503,
      error: `Razorpay ${mode}-mode credentials are not configured.`,
      errorCode: "PAYMENTS_NOT_CONFIGURED",
    };
  }
  const lower = clean.toLowerCase();
  if (mode === "live") {
    if (lower.startsWith("rzp_test_")) {
      return {
        ok: false,
        status: 403,
        error: "Razorpay test-mode keys (rzp_test_*) are permanently forbidden in production live mode.",
        errorCode: "TEST_KEY_FORBIDDEN_IN_PRODUCTION",
      };
    }
    if (!RZP_LIVE_KEY_ID_RE.test(clean)) {
      return {
        ok: false,
        status: 400,
        error: "Invalid Razorpay live key ID format. Configure a valid rzp_live_<alphanumeric> key ID.",
        errorCode: "INVALID_LIVE_KEY_ID",
      };
    }
    return { ok: true, keyId: clean, mode: "live" };
  }

  if (lower.startsWith("rzp_live_")) {
    return {
      ok: false,
      status: 403,
      error: "Live Razorpay keys are forbidden in non-production test mode. Use rzp_test_ credentials only.",
      errorCode: "LIVE_PAYMENTS_FORBIDDEN",
    };
  }
  if (!RZP_TEST_KEY_ID_RE.test(clean)) {
    return {
      ok: false,
      status: 400,
      error:
        "Invalid Razorpay test key ID format. Configure RAZORPAY_KEY_ID using a Razorpay Test Mode Key ID matching rzp_test_<alphanumeric> (not the Key Secret or a placeholder).",
      errorCode: "INVALID_TEST_KEY_ID",
    };
  }
  return { ok: true, keyId: clean, mode: "test" };
}

export function assertRazorpayTestModeKey(keyId: string | undefined):
  | { ok: true; keyId: string }
  | { ok: false; status: number; error: string; errorCode: string } {
  const res = assertRazorpayKeyForMode(keyId, "test");
  return res.ok ? { ok: true, keyId: res.keyId } : res;
}

export function resolveRazorpayCredentialsForMode(
  mode: BillingMode,
  env: EnvReader = defaultEnv(),
): { keyId: string; keySecret: string; webhookSecret: string } {
  if (mode === "live") {
    return {
      keyId: normalizeEnvSecret(env.get("RAZORPAY_LIVE_KEY_ID") || env.get("RAZORPAY_KEY_ID")),
      keySecret: normalizeEnvSecret(env.get("RAZORPAY_LIVE_KEY_SECRET") || env.get("RAZORPAY_KEY_SECRET")),
      webhookSecret: normalizeEnvSecret(env.get("RAZORPAY_LIVE_WEBHOOK_SECRET") || env.get("RAZORPAY_WEBHOOK_SECRET")),
    };
  }
  return {
    keyId: normalizeEnvSecret(env.get("RAZORPAY_TEST_KEY_ID") || env.get("RAZORPAY_KEY_ID")),
    keySecret: normalizeEnvSecret(env.get("RAZORPAY_TEST_KEY_SECRET") || env.get("RAZORPAY_KEY_SECRET")),
    webhookSecret: normalizeEnvSecret(env.get("RAZORPAY_TEST_WEBHOOK_SECRET") || env.get("RAZORPAY_WEBHOOK_SECRET")),
  };
}

export function resolveRazorpayPlanIdForMode(
  planCode: string,
  mode: BillingMode,
  dbTestPlanId: string | null | undefined,
  dbLivePlanId: string | null | undefined,
  env: EnvReader = defaultEnv(),
): string {
  const code = String(planCode || "").trim().toUpperCase();
  if (code !== "PRO" && code !== "BUSINESS") {
    return "";
  }
  if (mode === "live") {
    const fromLiveEnv = env.get(`RAZORPAY_LIVE_PLAN_ID_${code}`);
    return normalizeEnvSecret(fromLiveEnv || dbLivePlanId || "");
  }
  const fromTestEnv = env.get(`RAZORPAY_TEST_PLAN_ID_${code}`) || env.get(`RAZORPAY_PLAN_ID_${code}`);
  return normalizeEnvSecret(fromTestEnv || dbTestPlanId || "");
}

export function resolveRazorpayPlanId(
  planCode: string,
  dbTestPlanId: string | null | undefined,
  env: EnvReader = defaultEnv(),
): string {
  return resolveRazorpayPlanIdForMode(planCode, "test", dbTestPlanId, null, env);
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const normA = String(a || "").trim().toLowerCase();
  const normB = String(b || "").trim().toLowerCase();
  if (!normA || normA.length !== normB.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < normA.length; i++) {
    diff |= normA.charCodeAt(i) ^ normB.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSha256Hex(message: string, secret: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Official Razorpay Subscription Checkout signature formula:
 *   HMAC_SHA256(razorpay_payment_id + "|" + stored_razorpay_subscription_id, RAZORPAY_KEY_SECRET)
 */
export async function verifyRazorpaySubscriptionSignature(
  paymentId: string,
  storedSubscriptionId: string,
  providedSignature: string,
  keySecret: string,
): Promise<boolean> {
  const cleanSecret = normalizeEnvSecret(keySecret);
  if (
    !isValidRazorpayPaymentId(paymentId) ||
    !isValidRazorpaySubscriptionId(storedSubscriptionId) ||
    !isValidHexSha256(providedSignature) ||
    !cleanSecret
  ) {
    return false;
  }
  const expected = await hmacSha256Hex(
    `${paymentId.trim()}|${storedSubscriptionId.trim()}`,
    cleanSecret,
  );
  return timingSafeEqualHex(expected, providedSignature);
}

/**
 * Razorpay Webhook signature formula:
 *   HMAC_SHA256(raw_request_body_utf8, RAZORPAY_WEBHOOK_SECRET)
 */
export async function verifyRazorpayWebhookSignature(
  rawBody: string,
  providedSignature: string,
  webhookSecret: string,
): Promise<boolean> {
  const cleanSecret = normalizeEnvSecret(webhookSecret);
  if (!rawBody || !isValidHexSha256(providedSignature) || !cleanSecret) {
    return false;
  }
  const expected = await hmacSha256Hex(rawBody, cleanSecret);
  return timingSafeEqualHex(expected, providedSignature);
}

export function epochSecondsToIsoOrNull(raw: unknown): string | null {
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    return null;
  }
  return new Date(num * 1000).toISOString();
}

function buildBasicAuthHeader(keyId: string, keySecret: string): string {
  return `Basic ${btoa(`${keyId}:${keySecret}`)}`;
}

export interface RazorpayApiResult {
  ok: boolean;
  status: number;
  retryable: boolean;
  data: Record<string, unknown>;
}

export async function razorpayApiRequest(
  method: "GET" | "POST",
  path: string,
  keyId: string,
  keySecret: string,
  body?: Record<string, unknown>,
  expectedMode: BillingMode = "test",
): Promise<RazorpayApiResult> {
  const keyCheck = assertRazorpayKeyForMode(keyId, expectedMode);
  if (!keyCheck.ok) {
    return {
      ok: false,
      status: keyCheck.status,
      retryable: false,
      data: { error: { description: keyCheck.error, code: keyCheck.errorCode } },
    };
  }
  const cleanSecret = normalizeEnvSecret(keySecret);
  const headers: Record<string, string> = {
    Authorization: buildBasicAuthHeader(keyCheck.keyId, cleanSecret),
    Accept: "application/json",
  };
  let bodyStr: string | undefined = undefined;
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    bodyStr = JSON.stringify(body);
  }
  let resp: Response;
  try {
    resp = await fetch(`${RAZORPAY_API_BASE}${path}`, {
      method,
      headers,
      body: bodyStr,
    });
  } catch {
    return {
      ok: false,
      status: 503,
      retryable: true,
      data: {
        error: {
          code: "RAZORPAY_NETWORK_ERROR",
          description: "Unable to reach Razorpay API.",
        },
      },
    };
  }
  let parsed: Record<string, unknown> = {};
  try {
    const raw = await resp.json();
    if (raw && typeof raw === "object" && !Array.isArray(raw)) {
      parsed = raw as Record<string, unknown>;
    }
  } catch {
    parsed = {};
  }
  const retryable = resp.status >= 500 || resp.status === 429 || resp.status === 408;
  return { ok: resp.ok, status: resp.status, retryable, data: parsed };
}

export type VerifiedSubscriptionChargeResult =
  | {
      ok: true;
      paymentId: string;
      subscriptionId: string;
      invoiceId: string;
      planId: string;
      amountMinor: number;
      currency: "INR";
      paymentStatus: "captured";
      subscriptionStatus: "active" | "completed";
      invoiceStatus: "paid";
      currentStartIso: string | null;
      currentEndIso: string | null;
      nextBillingAtIso: string | null;
      invoiceShortUrl: string | null;
      paidCount: number;
      remainingCount: number;
      paymentCreatedAtIso: string | null;
      method: string;
    }
  | {
      ok: false;
      retryable: boolean;
      status: number;
      errorCode: string;
      error: string;
      paymentStatus?: string;
      subscriptionStatus?: string;
      invoiceStatus?: string;
    };

/**
 * Authoritative multi-object Razorpay API verification required BEFORE any paid activation or renewal.
 * Verifies ALL FIVE invariants directly from Razorpay's live REST API:
 *   1. Payment is `captured` (NEVER `authorized`!), currency === `INR`, amount === exact plan price,
 *      and payment references a real Razorpay `inv_*` invoice.
 *   2. Invoice is `paid`, belongs to the exact `subscription_id`, matches exact INR amount, and
 *      (when populated) matches `payment_id`.
 *   3. Subscription is `active` (or `completed` ONLY on verified renewal/reconciliation final cycle),
 *      matches exact `plan_id`, and has non-empty `notes.owner_id === expectedOwnerId`.
 *   4. Distinguishes transient Razorpay 5xx/429/network outages (`retryable: true` -> HTTP 503)
 *      from definitive verification failures (`retryable: false` -> HTTP 402/403).
 */
export async function verifyCapturedSubscriptionChargeWithRazorpay(
  keyId: string,
  keySecret: string,
  params: {
    paymentId: string;
    subscriptionId: string;
    invoiceIdHint?: string | null;
    expectedPlanId: string;
    expectedAmountMinor: number;
    expectedOwnerId: string;
    expectedPlanCode?: string | null;
    allowCompletedSubscription?: boolean;
    expectedMode?: BillingMode;
  },
): Promise<VerifiedSubscriptionChargeResult> {
  const {
    paymentId,
    subscriptionId,
    invoiceIdHint,
    expectedPlanId,
    expectedAmountMinor,
    expectedOwnerId,
    expectedPlanCode,
    allowCompletedSubscription,
    expectedMode = "test",
  } = params;

  if (
    !isValidRazorpayPaymentId(paymentId) ||
    !isValidRazorpaySubscriptionId(subscriptionId) ||
    !isValidRazorpayPlanId(expectedPlanId) ||
    !Number.isInteger(expectedAmountMinor) ||
    expectedAmountMinor <= 0 ||
    !expectedOwnerId
  ) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_VERIFICATION_PARAMETERS",
      error: "Payment verification parameters are invalid.",
    };
  }

  const [payResp, subResp] = await Promise.all([
    razorpayApiRequest("GET", `/payments/${encodeURIComponent(paymentId)}`, keyId, keySecret, undefined, expectedMode),
    razorpayApiRequest("GET", `/subscriptions/${encodeURIComponent(subscriptionId)}`, keyId, keySecret, undefined, expectedMode),
  ]);

  if (!payResp.ok || !subResp.ok) {
    const retryable = payResp.retryable || subResp.retryable;
    return {
      ok: false,
      retryable,
      status: retryable ? 503 : 402,
      errorCode: retryable ? "PROVIDER_VERIFICATION_UNAVAILABLE" : "PROVIDER_OBJECT_NOT_FOUND",
      error: retryable
        ? "Razorpay verification API temporarily unavailable. Activation deferred until verified."
        : "Payment or subscription record could not be confirmed with Razorpay.",
    };
  }

  const payData = payResp.data;
  const subData = subResp.data;

  const payStatus = String(payData.status || "").trim().toLowerCase();
  const payCurrency = String(payData.currency || "").trim().toUpperCase();
  const payAmount = Number(payData.amount);
  const payInvoiceId = String(payData.invoice_id || "").trim();
  const cleanHintInv = String(invoiceIdHint || "").trim();

  const subStatus = String(subData.status || "").trim().toLowerCase();
  const subPlanId = String(subData.plan_id || "").trim();
  const subNotes = (subData.notes as Record<string, unknown> | undefined) || {};
  const notesOwnerId = String(subNotes.owner_id || "").trim();
  const notesPlanCode = String(subNotes.plan_code || "").trim().toUpperCase();

  if (String(payData.id || "").trim() !== paymentId || String(subData.id || "").trim() !== subscriptionId) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "PROVIDER_ID_MISMATCH",
      error: "Razorpay object identifier mismatch.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  // Strict account ownership verification — NEVER accept empty/missing notes.owner_id
  if (!notesOwnerId || notesOwnerId !== expectedOwnerId) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "SUBSCRIPTION_OWNERSHIP_MISMATCH",
      error: "Subscription ownership metadata does not match the authenticated account.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  if (expectedPlanCode && notesPlanCode && notesPlanCode !== expectedPlanCode.toUpperCase()) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "SUBSCRIPTION_PLAN_NOTE_MISMATCH",
      error: "Subscription plan metadata mismatch.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  if (subPlanId !== expectedPlanId) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "PROVIDER_PLAN_MISMATCH",
      error: "Razorpay subscription plan does not match the requested Digital Black Box tier.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  // NEVER activate from `authenticated` mandate auth or uncaptured `authorized` payments!
  if (payStatus !== "captured") {
    return {
      ok: false,
      retryable: payStatus === "authorized",
      status: payStatus === "authorized" ? 503 : 402,
      errorCode: "PAYMENT_NOT_CAPTURED",
      error: `Payment status is '${payStatus || "unknown"}'; only verified 'captured' payments can activate paid plans.`,
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  if (subStatus !== "active" && !(Boolean(allowCompletedSubscription) && subStatus === "completed")) {
    return {
      ok: false,
      retryable: subStatus === "created" || subStatus === "authenticated",
      status: subStatus === "created" || subStatus === "authenticated" ? 503 : 402,
      errorCode: "SUBSCRIPTION_NOT_ACTIVE",
      error: `Subscription status is '${subStatus || "unknown"}'; mandate authentication alone does not activate paid plans.`,
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  // EXACT INR amount check — neither underpayment nor mismatched price accepted
  if (payCurrency !== "INR" || !Number.isInteger(payAmount) || payAmount !== expectedAmountMinor) {
    return {
      ok: false,
      retryable: false,
      status: 402,
      errorCode: "EXACT_AMOUNT_MISMATCH",
      error: "Captured payment currency or amount does not match the exact INR plan price.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  // Never activate a charge the provider already reports as refunded.
  if (Number(payData.amount_refunded ?? 0) !== 0 ||
      String(payData.refund_status || "").trim() !== "") {
    return {
      ok: false, retryable: false, status: 402,
      errorCode: "PAYMENT_ALREADY_REFUNDED",
      error: "Refunded payment cannot activate a paid plan.",
      paymentStatus: payStatus, subscriptionStatus: subStatus,
    };
  }

  // Require a valid Razorpay invoice binding payment -> subscription
  if (payInvoiceId && cleanHintInv && payInvoiceId !== cleanHintInv) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "INVOICE_MISMATCH",
      error: "Payment invoice identifier does not match webhook/checkout invoice.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }
  const invoiceId = payInvoiceId || cleanHintInv;
  if (!isValidRazorpayInvoiceId(invoiceId)) {
    return {
      ok: false,
      retryable: !invoiceId,
      status: !invoiceId ? 503 : 402,
      errorCode: "INVOICE_REQUIRED_FOR_ACTIVATION",
      error: "Captured payment is not bound to a valid Razorpay subscription invoice.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  const invResp = await razorpayApiRequest(
    "GET",
    `/invoices/${encodeURIComponent(invoiceId)}`,
    keyId,
    keySecret,
    undefined,
    expectedMode,
  );
  if (!invResp.ok) {
    return {
      ok: false,
      retryable: invResp.retryable,
      status: invResp.retryable ? 503 : 402,
      errorCode: invResp.retryable ? "PROVIDER_VERIFICATION_UNAVAILABLE" : "INVOICE_VERIFICATION_FAILED",
      error: invResp.retryable
        ? "Razorpay invoice verification temporarily unavailable."
        : "Unable to verify subscription invoice with Razorpay.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
    };
  }

  const invData = invResp.data;
  const invStatus = String(invData.status || "").trim().toLowerCase();
  const invSubId = String(invData.subscription_id || "").trim();
  const invPayId = String(invData.payment_id || "").trim();
  const invCurrency = String(invData.currency || "").trim().toUpperCase();
  const invAmountPaid = Number(invData.amount_paid ?? invData.amount);

  // A valid matching invoice can be visible before Razorpay marks it paid.
  // Retry only a plausible intermediate state, never an identity or price mismatch.
  if (
    String(invData.id || "").trim() === invoiceId &&
    invSubId === subscriptionId &&
    (!invPayId || invPayId === paymentId) &&
    invCurrency === "INR" &&
    Number(invData.amount) === expectedAmountMinor &&
    (invStatus === "issued" || invStatus === "partially_paid")
  ) {
    return {
      ok: false,
      retryable: true,
      status: 503,
      errorCode: "INVOICE_PAYMENT_PENDING",
      error: "Matching subscription invoice is not yet paid; retry verification.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
      invoiceStatus: invStatus,
    };
  }

  if (
    String(invData.id || "").trim() !== invoiceId ||
    invStatus !== "paid" ||
    invSubId !== subscriptionId ||
    (invPayId && invPayId !== paymentId) ||
    invCurrency !== "INR" ||
    !Number.isInteger(invAmountPaid) ||
    invAmountPaid !== expectedAmountMinor
  ) {
    return {
      ok: false,
      retryable: false,
      status: 402,
      errorCode: "INVOICE_NOT_PAID_OR_MISMATCHED",
      error: "Subscription invoice is not paid or does not match the captured payment and subscription.",
      paymentStatus: payStatus,
      subscriptionStatus: subStatus,
      invoiceStatus: invStatus,
    };
  }

  const currentStartIso =
    epochSecondsToIsoOrNull(subData.current_start) || epochSecondsToIsoOrNull(invData.billing_start);
  const currentEndIso =
    epochSecondsToIsoOrNull(subData.current_end) || epochSecondsToIsoOrNull(invData.billing_end);
  const nextBillingAtIso =
    subStatus === "completed"
      ? null
      : epochSecondsToIsoOrNull(subData.charge_at) || currentEndIso;

  return {
    ok: true,
    paymentId,
    subscriptionId,
    invoiceId,
    planId: subPlanId,
    amountMinor: expectedAmountMinor,
    currency: "INR",
    paymentStatus: "captured",
    subscriptionStatus: subStatus === "completed" ? "completed" : "active",
    invoiceStatus: "paid",
    currentStartIso,
    currentEndIso,
    nextBillingAtIso,
    invoiceShortUrl: sanitizeRazorpayHostedUrl(invData.short_url),
    paidCount: Number.isFinite(Number(subData.paid_count)) ? Math.max(0, Math.trunc(Number(subData.paid_count))) : 0,
    remainingCount: Number.isFinite(Number(subData.remaining_count)) ? Math.max(0, Math.trunc(Number(subData.remaining_count))) : 0,
    paymentCreatedAtIso: epochSecondsToIsoOrNull(payData.created_at ?? invData.paid_at),
    method: String(payData.method || "").trim(),
  };
}

export type CancelRazorpaySubscriptionResult =
  | {
      ok: true;
      subscriptionId: string;
      providerStatus: string;
      alreadyCanceled: boolean;
      currentEndIso: string | null;
      endedAtIso: string | null;
    }
  | {
      ok: false;
      retryable: boolean;
      status: number;
      errorCode: string;
      error: string;
    };

/**
 * Cancels a Razorpay subscription via `POST /v1/subscriptions/{id}/cancel`.
 * Supports `cancel_at_cycle_end: 1` (end of current billing period) and `0` (immediate).
 * Treats already-cancelled/completed subscriptions idempotently as canceled.
 */
export async function cancelRazorpaySubscription(
  keyId: string,
  keySecret: string,
  subscriptionId: string,
  cancelAtCycleEnd: boolean,
  expectedMode: BillingMode = "test",
): Promise<CancelRazorpaySubscriptionResult> {
  const cleanSub = normalizeEnvSecret(subscriptionId);
  if (!isValidRazorpaySubscriptionId(cleanSub)) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_SUBSCRIPTION_ID",
      error: "Valid Razorpay subscription ID is required.",
    };
  }

  const resp = await razorpayApiRequest(
    "POST",
    `/subscriptions/${encodeURIComponent(cleanSub)}/cancel`,
    keyId,
    keySecret,
    { cancel_at_cycle_end: cancelAtCycleEnd ? 1 : 0 },
    expectedMode,
  );

  if (resp.ok) {
    const provStatus = String(resp.data.status || (cancelAtCycleEnd ? "active" : "cancelled"))
      .trim()
      .toUpperCase();
    return {
      ok: true,
      subscriptionId: cleanSub,
      providerStatus: provStatus || "CANCELLED",
      alreadyCanceled: false,
      currentEndIso: epochSecondsToIsoOrNull(resp.data.current_end),
      endedAtIso: epochSecondsToIsoOrNull(resp.data.ended_at),
    };
  }

  const errObj = (resp.data.error as Record<string, unknown> | undefined) || {};
  const errDesc = String(errObj.description || "Unable to cancel Razorpay subscription.");
  const lowerDesc = errDesc.toLowerCase();
  if (
    resp.status === 400 &&
    (lowerDesc.includes("already cancelled") ||
      lowerDesc.includes("already canceled") ||
      lowerDesc.includes("already completed") ||
      lowerDesc.includes("cannot be cancelled") ||
      lowerDesc.includes("not cancellable"))
  ) {
    // Confirm live state from Razorpay to ensure we don't mask a real error
    const check = await razorpayApiRequest("GET", `/subscriptions/${encodeURIComponent(cleanSub)}`, keyId, keySecret, undefined, expectedMode);
    const liveSt = String(check.data.status || "").trim().toLowerCase();
    if (check.ok && (liveSt === "cancelled" || liveSt === "completed" || liveSt === "expired")) {
      return {
        ok: true,
        subscriptionId: cleanSub,
        providerStatus: liveSt.toUpperCase(),
        alreadyCanceled: true,
        currentEndIso: epochSecondsToIsoOrNull(check.data.current_end),
        endedAtIso: epochSecondsToIsoOrNull(check.data.ended_at),
      };
    }
  }

  return {
    ok: false,
    retryable: resp.retryable,
    status: resp.retryable ? 503 : 502,
    errorCode: String(errObj.code || "RAZORPAY_CANCEL_FAILED").slice(0, 80),
    error: errDesc.slice(0, 260),
  };
}

export async function fetchRazorpaySubscriptionAndInvoices(
  keyId: string,
  keySecret: string,
  subscriptionId: string,
  expectedMode: BillingMode = "test",
): Promise<
  | {
      ok: true;
      subscription: Record<string, unknown>;
      invoices: Record<string, unknown>[];
    }
  | {
      ok: false;
      retryable: boolean;
      status: number;
      errorCode: string;
      error: string;
    }
> {
  const cleanSub = normalizeEnvSecret(subscriptionId);
  if (!isValidRazorpaySubscriptionId(cleanSub)) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_SUBSCRIPTION_ID",
      error: "Valid Razorpay subscription ID is required.",
    };
  }

  const [subResp, invResp] = await Promise.all([
    razorpayApiRequest("GET", `/subscriptions/${encodeURIComponent(cleanSub)}`, keyId, keySecret, undefined, expectedMode),
    razorpayApiRequest("GET", `/invoices?subscription_id=${encodeURIComponent(cleanSub)}&count=10`, keyId, keySecret, undefined, expectedMode),
  ]);

  if (!subResp.ok) {
    return {
      ok: false,
      retryable: subResp.retryable,
      status: subResp.retryable ? 503 : 502,
      errorCode: subResp.retryable ? "PROVIDER_VERIFICATION_UNAVAILABLE" : "RAZORPAY_SUBSCRIPTION_FETCH_FAILED",
      error: "Unable to fetch live subscription state from Razorpay.",
    };
  }

  if (!invResp.ok) {
    return {
      ok: false,
      retryable: invResp.retryable,
      status: invResp.retryable ? 503 : 502,
      errorCode: invResp.retryable ? "PROVIDER_VERIFICATION_UNAVAILABLE" : "RAZORPAY_INVOICE_FETCH_FAILED",
      error: invResp.retryable
        ? "Razorpay invoice listing temporarily unavailable. Reconciliation deferred safely."
        : "Unable to fetch subscription invoices from Razorpay.",
    };
  }

  const rawItems = Array.isArray(invResp.data.items) ? invResp.data.items : [];
  const invoices = rawItems.filter(
    (item): item is Record<string, unknown> => Boolean(item && typeof item === "object" && !Array.isArray(item)),
  );

  return { ok: true, subscription: subResp.data, invoices };
}

export type VerifiedRazorpayRefundResult =
  | {
      ok: true;
      refundId: string;
      paymentId: string;
      amountMinor: number;
      currency: string;
      status: "PENDING" | "PROCESSED" | "FAILED";
      speedRequested: string;
      speedProcessed: string;
      acquirerArn: string;
      createdAtIso: string | null;
    }
  | {
      ok: false;
      retryable: boolean;
      status: number;
      errorCode: string;
      error: string;
    };

/**
 * Authoritatively verifies a Razorpay refund object via `GET /v1/refunds/:id`
 * before mutating payment refund totals or revoking any subscription.
 */
export async function verifyRazorpayRefundWithApi(
  keyId: string,
  keySecret: string,
  refundId: string,
  expectedPaymentId: string | null,
  expectedMode: BillingMode = "test",
): Promise<VerifiedRazorpayRefundResult> {
  const cleanRefundId = normalizeEnvSecret(refundId);
  if (!isValidRazorpayRefundId(cleanRefundId)) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_REFUND_ID",
      error: "Valid Razorpay refund ID is required.",
    };
  }

  const resp = await razorpayApiRequest(
    "GET",
    `/refunds/${encodeURIComponent(cleanRefundId)}`,
    keyId,
    keySecret,
    undefined,
    expectedMode,
  );
  if (!resp.ok) {
    const errObj = (resp.data?.error as { code?: string; description?: string } | undefined) || {};
    const errCode = String(errObj.code || "");
    const isKeyBlock =
      errCode === "TEST_KEY_FORBIDDEN_IN_PRODUCTION" ||
      errCode === "LIVE_PAYMENTS_FORBIDDEN";
    return {
      ok: false,
      retryable: resp.retryable,
      status: isKeyBlock ? 403 : resp.retryable ? 503 : 402,
      errorCode: isKeyBlock
        ? errCode
        : resp.retryable
        ? "PROVIDER_VERIFICATION_UNAVAILABLE"
        : "REFUND_VERIFICATION_FAILED",
      error: isKeyBlock
        ? String(errObj.description || "Cross-environment Razorpay key rejected.")
        : resp.retryable
        ? "Razorpay refund verification API temporarily unavailable."
        : "Refund record could not be confirmed with Razorpay.",
    };
  }

  const d = resp.data;
  const apiId = String(d.id || "").trim();
  const apiPayId = String(d.payment_id || "").trim();
  const apiCurrency = String(d.currency || "").trim().toUpperCase();
  const apiAmount = Number(d.amount);
  const rawStatus = String(d.status || "").trim().toLowerCase();

  if (apiId !== cleanRefundId || !isValidRazorpayPaymentId(apiPayId)) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "REFUND_ID_MISMATCH",
      error: "Razorpay refund identifier or parent payment ID mismatch.",
    };
  }
  if (expectedPaymentId && apiPayId !== expectedPaymentId) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "REFUND_PAYMENT_MISMATCH",
      error: "Refund parent payment ID does not match webhook payload.",
    };
  }
  if (apiCurrency !== "INR" || !Number.isInteger(apiAmount) || apiAmount <= 0) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_REFUND_AMOUNT",
      error: "Verified refund currency or amount is invalid.",
    };
  }

  const mappedStatus: "PENDING" | "PROCESSED" | "FAILED" =
    rawStatus === "processed" ? "PROCESSED" : rawStatus === "failed" ? "FAILED" : "PENDING";
  const acq = (d.acquirer_data as Record<string, unknown> | undefined) || {};

  return {
    ok: true,
    refundId: apiId,
    paymentId: apiPayId,
    amountMinor: apiAmount,
    currency: apiCurrency,
    status: mappedStatus,
    speedRequested: String(d.speed_requested || "").trim().slice(0, 40),
    speedProcessed: String(d.speed_processed || "").trim().slice(0, 40),
    acquirerArn: String(acq.arn || acq.rrn || "").trim().slice(0, 128),
    createdAtIso: epochSecondsToIsoOrNull(d.created_at),
  };
}

export type VerifiedRazorpayDisputeResult =
  | {
      ok: true;
      disputeId: string;
      paymentId: string;
      amountMinor: number;
      amountDeductedMinor: number;
      currency: string;
      status: "OPEN" | "UNDER_REVIEW" | "ACTION_REQUIRED" | "WON" | "LOST" | "CLOSED";
      reasonCode: string;
      phase: string;
      respondByIso: string | null;
      createdAtIso: string | null;
    }
  | {
      ok: false;
      retryable: boolean;
      status: number;
      errorCode: string;
      error: string;
    };

/**
 * Authoritatively verifies a Razorpay chargeback/dispute object via `GET /v1/disputes/:id`
 * before updating dispute records or revoking any subscription on lost disputes.
 */
export async function verifyRazorpayDisputeWithApi(
  keyId: string,
  keySecret: string,
  disputeId: string,
  expectedPaymentId: string | null,
  expectedMode: BillingMode = "test",
): Promise<VerifiedRazorpayDisputeResult> {
  const cleanDispId = normalizeEnvSecret(disputeId);
  if (!isValidRazorpayDisputeId(cleanDispId)) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_DISPUTE_ID",
      error: "Valid Razorpay dispute ID is required.",
    };
  }

  const resp = await razorpayApiRequest(
    "GET",
    `/disputes/${encodeURIComponent(cleanDispId)}`,
    keyId,
    keySecret,
    undefined,
    expectedMode,
  );
  if (!resp.ok) {
    const errObj = (resp.data?.error as { code?: string; description?: string } | undefined) || {};
    const errCode = String(errObj.code || "");
    const isKeyBlock =
      errCode === "TEST_KEY_FORBIDDEN_IN_PRODUCTION" ||
      errCode === "LIVE_PAYMENTS_FORBIDDEN";
    return {
      ok: false,
      retryable: resp.retryable,
      status: isKeyBlock ? 403 : resp.retryable ? 503 : 402,
      errorCode: isKeyBlock
        ? errCode
        : resp.retryable
        ? "PROVIDER_VERIFICATION_UNAVAILABLE"
        : "DISPUTE_VERIFICATION_FAILED",
      error: isKeyBlock
        ? String(errObj.description || "Cross-environment Razorpay key rejected.")
        : resp.retryable
        ? "Razorpay dispute verification API temporarily unavailable."
        : "Dispute record could not be confirmed with Razorpay.",
    };
  }

  const d = resp.data;
  const apiId = String(d.id || "").trim();
  const apiPayId = String(d.payment_id || "").trim();
  const apiCurrency = String(d.currency || "").trim().toUpperCase();
  const apiAmount = Number(d.amount);
  const apiDeducted = Number(d.amount_deducted ?? 0);
  const rawStatus = String(d.status || "").trim().toLowerCase();

  if (apiId !== cleanDispId || !isValidRazorpayPaymentId(apiPayId)) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "DISPUTE_ID_MISMATCH",
      error: "Razorpay dispute identifier or parent payment ID mismatch.",
    };
  }
  if (expectedPaymentId && apiPayId !== expectedPaymentId) {
    return {
      ok: false,
      retryable: false,
      status: 403,
      errorCode: "DISPUTE_PAYMENT_MISMATCH",
      error: "Dispute parent payment ID does not match webhook payload.",
    };
  }
  if (apiCurrency !== "INR" || !Number.isInteger(apiAmount) || apiAmount <= 0) {
    return {
      ok: false,
      retryable: false,
      status: 400,
      errorCode: "INVALID_DISPUTE_AMOUNT",
      error: "Verified dispute currency or amount is invalid.",
    };
  }

  const statusMap: Record<string, "OPEN" | "UNDER_REVIEW" | "ACTION_REQUIRED" | "WON" | "LOST" | "CLOSED"> = {
    open: "OPEN",
    under_review: "UNDER_REVIEW",
    action_required: "ACTION_REQUIRED",
    won: "WON",
    lost: "LOST",
    closed: "CLOSED",
  };
  const mappedStatus = statusMap[rawStatus] || "OPEN";

  return {
    ok: true,
    disputeId: apiId,
    paymentId: apiPayId,
    amountMinor: apiAmount,
    amountDeductedMinor: Number.isFinite(apiDeducted) && apiDeducted > 0 ? Math.trunc(apiDeducted) : 0,
    currency: apiCurrency,
    status: mappedStatus,
    reasonCode: String(d.reason_code || "").trim().slice(0, 80),
    phase: String(d.phase || "").trim().slice(0, 40),
    respondByIso: epochSecondsToIsoOrNull(d.respond_by),
    createdAtIso: epochSecondsToIsoOrNull(d.created_at),
  };
}
