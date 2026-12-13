// Native Node 24 TypeScript runtime unit tests for Phase 6B Edge Function shared modules:
//   - supabase/functions/_shared/supabase_keys.ts
//   - supabase/functions/_shared/razorpay.ts
// Exercises named `phase6b_staging` lookup in `SUPABASE_SECRET_KEYS`, legacy production fallback,
// strict `apikey` vs `Authorization: Bearer` header separation, ECC P-256 JWT extraction,
// and Razorpay Test Mode Key ID format verification without weakening live-key rejection.

import test from "node:test";
import assert from "node:assert/strict";

import {
  applySupabaseAdminHeaders,
  buildUserAuthVerificationHeaders,
  extractUserBearerJwt,
  isOpaqueSupabaseKey,
  normalizeEnvSecret,
  resolveSupabaseAuthApiKey,
  resolveSupabaseSecretKey,
  type EnvReader,
} from "../supabase/functions/_shared/supabase_keys.ts";
import {
  assertBillingRuntimeEnv,
  assertNonProductionTestBillingEnv,
  assertRazorpayKeyForMode,
  assertRazorpayTestModeKey,
  cancelRazorpaySubscription,
  fetchRazorpaySubscriptionAndInvoices,
  hmacSha256Hex,
  resolveRazorpayCredentialsForMode,
  resolveRazorpayPlanIdForMode,
  sanitizeRazorpayHostedUrl,
  verifyCapturedSubscriptionChargeWithRazorpay,
  verifyRazorpayDisputeWithApi,
  verifyRazorpayRefundWithApi,
  verifyRazorpaySubscriptionSignature,
  verifyRazorpayWebhookSignature,
} from "../supabase/functions/_shared/razorpay.ts";

function makeEnv(entries: Record<string, string | undefined>): EnvReader {
  return {
    get(name: string): string | undefined {
      return entries[name];
    },
  };
}

const MOCK_SECRET_STAGING = "sb_secret_mockStagingKeyValue000111222";
const MOCK_SECRET_DEFAULT = "sb_secret_mockDefaultKeyValue000333444";
const MOCK_PUBLISHABLE = "sb_publishable_mockPubKeyValue000555666";
const MOCK_LEGACY_JWT =
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.legacy_mock_sig_123456";
const MOCK_ECC_USER_JWT =
  "eyJhbGciOiJFUzI1NiIsImtpZCI6IjVjMzg0ZWEwLTQyYTktNGQ2Yy1iMDExLTAyNWVhZjk4ZjQ4OCIsInR5cCI6IkpXVCJ9." +
  "eyJzdWIiOiIxMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTUiLCJyb2xlIjoiYXV0aGVudGljYXRlZCJ9." +
  "es256_mock_signature_abcdef123456";

test("resolveSupabaseSecretKey prefers named phase6b_staging in SUPABASE_SECRET_KEYS over default and disabled legacy key", () => {
  const env = makeEnv({
    SUPABASE_SECRET_KEYS: JSON.stringify({
      default: MOCK_SECRET_DEFAULT,
      phase6b_staging: MOCK_SECRET_STAGING,
    }),
    SUPABASE_SERVICE_ROLE_KEY: MOCK_LEGACY_JWT,
  });

  const resolved = resolveSupabaseSecretKey(env);
  assert.ok(resolved);
  assert.equal(resolved.key, MOCK_SECRET_STAGING);
  assert.equal(resolved.source, "SUPABASE_SECRET_KEYS:phase6b_staging");
  assert.equal(resolved.isOpaque, true);
});

test("resolveSupabaseSecretKey supports explicit DBB_SUPABASE_SECRET_KEY_NAME override and falls back to legacy production key when no sb_secret_ exists", () => {
  const customEnv = makeEnv({
    DBB_SUPABASE_SECRET_KEY_NAME: "rotated_key",
    SUPABASE_SECRET_KEYS: JSON.stringify({
      phase6b_staging: MOCK_SECRET_STAGING,
      rotated_key: "sb_secret_mockRotatedKeyValue000999",
    }),
  });
  const resCustom = resolveSupabaseSecretKey(customEnv);
  assert.ok(resCustom);
  assert.equal(resCustom.source, "SUPABASE_SECRET_KEYS:rotated_key");
  assert.equal(resCustom.isOpaque, true);

  // Existing production compatibility: no SUPABASE_SECRET_KEYS -> falls back cleanly to legacy JWT
  const prodEnv = makeEnv({
    SUPABASE_SERVICE_ROLE_KEY: MOCK_LEGACY_JWT,
  });
  const resProd = resolveSupabaseSecretKey(prodEnv);
  assert.ok(resProd);
  assert.equal(resProd.key, MOCK_LEGACY_JWT);
  assert.equal(resProd.source, "SUPABASE_SERVICE_ROLE_KEY_LEGACY");
  assert.equal(resProd.isOpaque, false);
});

test("resolveSupabaseAuthApiKey prefers sb_publishable_* and falls back to opaque sb_secret_* when legacy anon is disabled", () => {
  const pubEnv = makeEnv({
    SUPABASE_PUBLISHABLE_KEYS: JSON.stringify({ default: MOCK_PUBLISHABLE }),
    SUPABASE_ANON_KEY: MOCK_LEGACY_JWT,
  });
  const resPub = resolveSupabaseAuthApiKey(pubEnv);
  assert.ok(resPub);
  assert.equal(resPub.key, MOCK_PUBLISHABLE);
  assert.equal(resPub.isOpaque, true);

  // Staging when legacy anon is disabled and only SUPABASE_SECRET_KEYS is injected -> NEVER picks disabled legacy anon!
  const secretOnlyStagingEnv = makeEnv({
    SUPABASE_SECRET_KEYS: JSON.stringify({ phase6b_staging: MOCK_SECRET_STAGING }),
    SUPABASE_ANON_KEY: MOCK_LEGACY_JWT,
  });
  const resStg = resolveSupabaseAuthApiKey(secretOnlyStagingEnv);
  assert.ok(resStg);
  assert.equal(resStg.key, MOCK_SECRET_STAGING);
  assert.equal(resStg.isOpaque, true);

  // Production compatibility when only legacy anon JWT exists
  const prodLegacyEnv = makeEnv({
    SUPABASE_ANON_KEY: MOCK_LEGACY_JWT,
  });
  const resProd = resolveSupabaseAuthApiKey(prodLegacyEnv);
  assert.ok(resProd);
  assert.equal(resProd.key, MOCK_LEGACY_JWT);
  assert.equal(resProd.isOpaque, false);
});

test("applySupabaseAdminHeaders sends opaque sb_secret_* in apikey ONLY and strips Authorization Bearer sb_*", () => {
  // Simulate @supabase/supabase-js injecting Authorization: Bearer sb_secret_...
  const headers = new Headers({
    Authorization: `Bearer ${MOCK_SECRET_STAGING}`,
  });
  applySupabaseAdminHeaders(headers, MOCK_SECRET_STAGING);
  assert.equal(headers.get("apikey"), MOCK_SECRET_STAGING);
  assert.equal(headers.get("Authorization"), null);

  // Legacy production JWT preserves Authorization Bearer
  const legacyHeaders = new Headers();
  applySupabaseAdminHeaders(legacyHeaders, MOCK_LEGACY_JWT);
  assert.equal(legacyHeaders.get("apikey"), MOCK_LEGACY_JWT);
  assert.equal(legacyHeaders.get("Authorization"), `Bearer ${MOCK_LEGACY_JWT}`);
});

test("extractUserBearerJwt accepts ECC P-256 user JWTs and strictly rejects opaque API keys passed as Bearer", () => {
  assert.equal(isOpaqueSupabaseKey(MOCK_PUBLISHABLE), true);
  assert.equal(isOpaqueSupabaseKey(MOCK_SECRET_STAGING), true);
  assert.equal(isOpaqueSupabaseKey(MOCK_ECC_USER_JWT), false);

  const ok = extractUserBearerJwt(`Bearer ${MOCK_ECC_USER_JWT}`);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(ok.jwt, MOCK_ECC_USER_JWT);
  }

  for (const badHeader of [
    "",
    null,
    `Bearer ${MOCK_PUBLISHABLE}`,
    `Bearer ${MOCK_SECRET_STAGING}`,
    "Bearer not-a-jwt",
    "Basic dXNlcjpwYXNz",
  ]) {
    const res = extractUserBearerJwt(badHeader);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.status, 401);
    }
  }

  const hdrs = buildUserAuthVerificationHeaders(MOCK_PUBLISHABLE, MOCK_ECC_USER_JWT);
  assert.equal(hdrs.apikey, MOCK_PUBLISHABLE);
  assert.equal(hdrs.Authorization, `Bearer ${MOCK_ECC_USER_JWT}`);
});

test("assertRazorpayTestModeKey validates official Razorpay test key format, sanitizes quotes/BOM, and strictly blocks live keys", () => {
  // Real Razorpay Test Key ID formats (alphanumeric suffix, typically 14 chars, 8-48 supported)
  for (const validRaw of [
    "rzp_test_1DP5mmOlF5G5ag",
    "rzp_test_mockkey123456",
    '  "rzp_test_1DP5mmOlF5G5ag"  ',
    "\uFEFF'rzp_test_S123456789abcd'\r\n",
  ]) {
    const res = assertRazorpayTestModeKey(validRaw);
    assert.equal(res.ok, true, `Expected valid test key for ${JSON.stringify(validRaw)}`);
    if (res.ok) {
      assert.ok(res.keyId.startsWith("rzp_test_"));
      assert.equal(res.keyId.includes('"'), false);
    }
  }

  // Live keys MUST ALWAYS return 403 LIVE_PAYMENTS_FORBIDDEN (case-insensitive & even when quoted!)
  for (const liveRaw of [
    "rzp_live_ABC1234567890",
    "RZP_LIVE_ABC1234567890",
    '"rzp_live_ABC1234567890"',
    "\uFEFFrzp_live_1234567890abcd",
  ]) {
    const res = assertRazorpayTestModeKey(liveRaw);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.status, 403);
      assert.equal(res.errorCode, "LIVE_PAYMENTS_FORBIDDEN");
      assert.equal(res.error.includes("ABC1234567890"), false); // never echo secrets
    }
  }

  // Swapped Key Secret (no rzp_test_ prefix), placeholder with underscores, or short junk -> 400 INVALID_TEST_KEY_ID
  for (const invalidRaw of [
    "AbCdEfGhIjKlMnOpQrStUvWx",
    "rzp_test_REPLACE_ME",
    "rzp_test_123",
    "plan_1234567890abcd",
  ]) {
    const res = assertRazorpayTestModeKey(invalidRaw);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.status, 400);
      assert.equal(res.errorCode, "INVALID_TEST_KEY_ID");
      assert.equal(res.error.includes(invalidRaw), false); // never echo raw key value
    }
  }

  // Missing key -> 503 PAYMENTS_NOT_CONFIGURED
  const emptyRes = assertRazorpayTestModeKey("   ");
  assert.equal(emptyRes.ok, false);
  if (!emptyRes.ok) {
    assert.equal(emptyRes.status, 503);
    assert.equal(emptyRes.errorCode, "PAYMENTS_NOT_CONFIGURED");
  }
});

test("assertNonProductionTestBillingEnv blocks production and HMAC signature helpers work identically", async () => {
  const prodRes = assertNonProductionTestBillingEnv(
    makeEnv({ BILLING_ENVIRONMENT: "production", RAZORPAY_TEST_MODE_ENABLED: "true" }),
  );
  assert.equal(prodRes.ok, false);
  if (!prodRes.ok) {
    assert.equal(prodRes.status, 403);
    assert.equal(prodRes.errorCode, "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION");
  }

  const stgRes = assertNonProductionTestBillingEnv(
    makeEnv({ BILLING_ENVIRONMENT: ' "staging" ', RAZORPAY_TEST_MODE_ENABLED: "true" }),
  );
  assert.equal(stgRes.ok, true);

  assert.equal(normalizeEnvSecret('  "secret_val_123"  '), "secret_val_123");

  const secret = "test_hmac_secret_123456";
  const sig = await hmacSha256Hex("pay_1234567890|sub_1234567890", secret);
  assert.equal(
    await verifyRazorpaySubscriptionSignature("pay_1234567890", "sub_1234567890", sig, `"${secret}"`),
    true,
  );
  const raw = '{"event":"payment.failed"}';
  const wsig = await hmacSha256Hex(raw, secret);
  assert.equal(await verifyRazorpayWebhookSignature(raw, wsig, secret), true);
  assert.equal(await verifyRazorpayWebhookSignature(raw + " ", wsig, secret), false);
});

test("Phase 6C sanitizeRazorpayHostedUrl allows only official Razorpay domains and blocks open redirects", () => {
  assert.equal(sanitizeRazorpayHostedUrl("https://rzp.io/i/TestInv123"), "https://rzp.io/i/TestInv123");
  assert.equal(
    sanitizeRazorpayHostedUrl("https://api.razorpay.com/v1/invoices/inv_123"),
    "https://api.razorpay.com/v1/invoices/inv_123",
  );
  assert.equal(
    sanitizeRazorpayHostedUrl("https://pages.razorpay.com/sub/abc123"),
    "https://pages.razorpay.com/sub/abc123",
  );
  for (const bad of [
    "",
    "http://rzp.io/i/insecure",
    "https://evil.example/https://rzp.io/i/phish",
    "https://rzp.io.evil.example/i/phish",
    "javascript:alert(1)",
    "https://rzp.io/i/has space",
  ]) {
    assert.equal(sanitizeRazorpayHostedUrl(bad), null, `Expected null for ${bad}`);
  }
});

test("Phase 6C cancelRazorpaySubscription and final-cycle completed charge verification work safely", async () => {
  const origFetch = globalThis.fetch;
  const calls: Array<{ url: string; method: string; body?: string }> = [];
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const method = String(init?.method || "GET").toUpperCase();
    const body = typeof init?.body === "string" ? init.body : undefined;
    calls.push({ url, method, body });

    if (url.endsWith("/subscriptions/sub_cycle12/cancel") && method === "POST") {
      return new Response(
        JSON.stringify({ id: "sub_cycle12", status: "active", current_end: 1800000000 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/subscriptions/sub_alreadydone01/cancel") && method === "POST") {
      return new Response(
        JSON.stringify({ error: { code: "BAD_REQUEST_ERROR", description: "Subscription is already cancelled" } }),
        { status: 400, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/subscriptions/sub_alreadydone01") && method === "GET") {
      return new Response(
        JSON.stringify({ id: "sub_alreadydone01", status: "cancelled", current_end: 1800000000 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/payments/pay_final12")) {
      return new Response(
        JSON.stringify({
          id: "pay_final12",
          status: "captured",
          amount: 29900,
          currency: "INR",
          invoice_id: "inv_final12",
          method: "upi",
          created_at: 1796985000,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/subscriptions/sub_cycle12") && method === "GET") {
      return new Response(
        JSON.stringify({
          id: "sub_cycle12",
          status: "completed",
          plan_id: "plan_protest12345",
          paid_count: 12,
          remaining_count: 0,
          current_start: 1796985000,
          current_end: 1799577000,
          notes: { owner_id: "00000000-0000-0000-0000-000000000099", plan_code: "PRO" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/invoices/inv_final12")) {
      return new Response(
        JSON.stringify({
          id: "inv_final12",
          status: "paid",
          subscription_id: "sub_cycle12",
          payment_id: "pay_final12",
          amount_paid: 29900,
          currency: "INR",
          short_url: "https://rzp.io/i/invfinal12",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    return new Response(JSON.stringify({ error: { description: "Not found" } }), { status: 404 });
  }) as typeof fetch;

  try {
    // 1. Cycle-end cancel sends cancel_at_cycle_end: 1
    const c1 = await cancelRazorpaySubscription("rzp_test_1DP5mmOlF5G5ag", "secret_test_123456", "sub_cycle12", true);
    assert.equal(c1.ok, true);
    if (c1.ok) {
      assert.equal(c1.providerStatus, "ACTIVE");
      assert.equal(c1.alreadyCanceled, false);
    }
    assert.equal(calls[0].body, JSON.stringify({ cancel_at_cycle_end: 1 }));

    // 2. Already-cancelled 400 confirms live cancelled state idempotently
    const c2 = await cancelRazorpaySubscription("rzp_test_1DP5mmOlF5G5ag", "secret_test_123456", "sub_alreadydone01", false);
    assert.equal(c2.ok, true);
    if (c2.ok) {
      assert.equal(c2.alreadyCanceled, true);
      assert.equal(c2.providerStatus, "CANCELLED");
    }

    // 3. Final-cycle `completed` subscription rejected when allowCompletedSubscription=false, accepted when true!
    const denied = await verifyCapturedSubscriptionChargeWithRazorpay("rzp_test_1DP5mmOlF5G5ag", "secret_test_123456", {
      paymentId: "pay_final12",
      subscriptionId: "sub_cycle12",
      expectedPlanId: "plan_protest12345",
      expectedAmountMinor: 29900,
      expectedOwnerId: "00000000-0000-0000-0000-000000000099",
      expectedPlanCode: "PRO",
      allowCompletedSubscription: false,
    });
    assert.equal(denied.ok, false);

    const allowed = await verifyCapturedSubscriptionChargeWithRazorpay("rzp_test_1DP5mmOlF5G5ag", "secret_test_123456", {
      paymentId: "pay_final12",
      subscriptionId: "sub_cycle12",
      expectedPlanId: "plan_protest12345",
      expectedAmountMinor: 29900,
      expectedOwnerId: "00000000-0000-0000-0000-000000000099",
      expectedPlanCode: "PRO",
      allowCompletedSubscription: true,
    });
    assert.equal(allowed.ok, true);
    if (allowed.ok) {
      assert.equal(allowed.subscriptionStatus, "completed");
      assert.equal(allowed.nextBillingAtIso, null);
      assert.equal(allowed.invoiceShortUrl, "https://rzp.io/i/invfinal12");
      assert.equal(allowed.paidCount, 12);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 6C fetchRazorpaySubscriptionAndInvoices fails closed with retryable 503 when /invoices errors", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes("/subscriptions/sub_invoutage01")) {
      return new Response(JSON.stringify({ id: "sub_invoutage01", status: "active" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (url.includes("/invoices?subscription_id=sub_invoutage01")) {
      return new Response(JSON.stringify({ error: { description: "Temporary upstream failure" } }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      });
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;

  try {
    const res = await fetchRazorpaySubscriptionAndInvoices(
      "rzp_test_1DP5mmOlF5G5ag",
      "secret_test_123456",
      "sub_invoutage01",
    );
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.retryable, true);
      assert.equal(res.status, 503);
      assert.equal(res.errorCode, "PROVIDER_VERIFICATION_UNAVAILABLE");
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("Phase 6D assertBillingRuntimeEnv enforces fail-closed dual-mode isolation and selective emergency kill switch", () => {
  // 1. Default unset env -> production, disabled (503 LIVE_PAYMENTS_DISABLED)
  const defRes = assertBillingRuntimeEnv("new_checkout", makeEnv({}));
  assert.equal(defRes.ok, false);
  if (!defRes.ok) {
    assert.equal(defRes.status, 503);
    assert.equal(defRes.errorCode, "LIVE_PAYMENTS_DISABLED");
  }

  // 2. Production with RAZORPAY_TEST_MODE_ENABLED=true -> 403 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION (even if live also true!)
  for (const liveFlag of ["false", "true"]) {
    const r = assertBillingRuntimeEnv(
      "new_checkout",
      makeEnv({
        BILLING_ENVIRONMENT: "production",
        RAZORPAY_TEST_MODE_ENABLED: "true",
        RAZORPAY_LIVE_MODE_ENABLED: liveFlag,
      }),
    );
    assert.equal(r.ok, false);
    if (!r.ok) {
      assert.equal(r.status, 403);
      assert.equal(r.errorCode, "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION");
    }
  }

  // 3. Staging with RAZORPAY_LIVE_MODE_ENABLED=true -> 403 LIVE_PAYMENTS_FORBIDDEN (even if test also true!)
  for (const testFlag of ["false", "true"]) {
    const r = assertBillingRuntimeEnv(
      "new_checkout",
      makeEnv({
        BILLING_ENVIRONMENT: "staging",
        RAZORPAY_LIVE_MODE_ENABLED: "true",
        RAZORPAY_TEST_MODE_ENABLED: testFlag,
      }),
    );
    assert.equal(r.ok, false);
    if (!r.ok) {
      assert.equal(r.status, 403);
      assert.equal(r.errorCode, "LIVE_PAYMENTS_FORBIDDEN");
    }
  }

  // 4. Production live enabled + emergency kill switch ON:
  //    blocks new_checkout (503 BILLING_CHECKOUT_PAUSED) while ALLOWING lifecycle & webhook!
  const prodPausedEnv = makeEnv({
    BILLING_ENVIRONMENT: "production",
    RAZORPAY_LIVE_MODE_ENABLED: "true",
    RAZORPAY_TEST_MODE_ENABLED: "false",
    BILLING_EMERGENCY_KILL_SWITCH: "true",
  });
  const chkBlocked = assertBillingRuntimeEnv("new_checkout", prodPausedEnv);
  assert.equal(chkBlocked.ok, false);
  if (!chkBlocked.ok) {
    assert.equal(chkBlocked.status, 503);
    assert.equal(chkBlocked.errorCode, "BILLING_CHECKOUT_PAUSED");
  }
  const lifeOk = assertBillingRuntimeEnv("lifecycle", prodPausedEnv);
  assert.equal(lifeOk.ok, true);
  if (lifeOk.ok) {
    assert.equal(lifeOk.mode, "live");
    assert.equal(lifeOk.isTestMode, false);
  }
  const hookOk = assertBillingRuntimeEnv("webhook", prodPausedEnv);
  assert.equal(hookOk.ok, true);

  // 5. Staging test enabled + emergency kill switch ON: same selective pause!
  const stgPausedEnv = makeEnv({
    BILLING_ENVIRONMENT: "staging",
    RAZORPAY_TEST_MODE_ENABLED: "true",
    BILLING_EMERGENCY_KILL_SWITCH: "true",
  });
  const stgChk = assertBillingRuntimeEnv("new_checkout", stgPausedEnv);
  assert.equal(stgChk.ok, false);
  if (!stgChk.ok) assert.equal(stgChk.errorCode, "BILLING_CHECKOUT_PAUSED");
  assert.equal(assertBillingRuntimeEnv("lifecycle", stgPausedEnv).ok, true);
  assert.equal(assertBillingRuntimeEnv("webhook", stgPausedEnv).ok, true);
});

test("Phase 6D assertRazorpayKeyForMode and credential/plan resolvers strictly segregate live vs test", () => {
  const liveOk = assertRazorpayKeyForMode("rzp_live_MockProdKey1234", "live");
  assert.equal(liveOk.ok, true);
  if (liveOk.ok) {
    assert.equal(liveOk.mode, "live");
    assert.equal(liveOk.keyId, "rzp_live_MockProdKey1234");
  }

  // Test key in live mode -> 403 TEST_KEY_FORBIDDEN_IN_PRODUCTION
  const testInLive = assertRazorpayKeyForMode("rzp_test_1DP5mmOlF5G5ag", "live");
  assert.equal(testInLive.ok, false);
  if (!testInLive.ok) {
    assert.equal(testInLive.status, 403);
    assert.equal(testInLive.errorCode, "TEST_KEY_FORBIDDEN_IN_PRODUCTION");
  }

  // Live key in test mode -> 403 LIVE_PAYMENTS_FORBIDDEN
  const liveInTest = assertRazorpayKeyForMode("rzp_live_MockProdKey1234", "test");
  assert.equal(liveInTest.ok, false);
  if (!liveInTest.ok) {
    assert.equal(liveInTest.status, 403);
    assert.equal(liveInTest.errorCode, "LIVE_PAYMENTS_FORBIDDEN");
  }

  // Segregated credential & plan resolvers never leak test values into live or vice versa
  const env = makeEnv({
    RAZORPAY_LIVE_KEY_ID: "rzp_live_MockProdKey1234",
    RAZORPAY_LIVE_KEY_SECRET: "live_secret_mock_value_1234",
    RAZORPAY_LIVE_WEBHOOK_SECRET: "live_whsec_mock_value_1234",
    RAZORPAY_TEST_KEY_ID: "rzp_test_1DP5mmOlF5G5ag",
    RAZORPAY_TEST_KEY_SECRET: "test_secret_mock_value_1234",
    RAZORPAY_TEST_WEBHOOK_SECRET: "test_whsec_mock_value_1234",
    RAZORPAY_LIVE_PLAN_ID_PRO: "plan_livepro99999",
    RAZORPAY_TEST_PLAN_ID_PRO: "plan_testpro11111",
  });
  const liveCreds = resolveRazorpayCredentialsForMode("live", env);
  assert.equal(liveCreds.keyId, "rzp_live_MockProdKey1234");
  assert.equal(liveCreds.webhookSecret, "live_whsec_mock_value_1234");
  const testCreds = resolveRazorpayCredentialsForMode("test", env);
  assert.equal(testCreds.keyId, "rzp_test_1DP5mmOlF5G5ag");
  assert.equal(testCreds.webhookSecret, "test_whsec_mock_value_1234");

  assert.equal(resolveRazorpayPlanIdForMode("PRO", "live", "plan_dbtest", "plan_dblive", env), "plan_livepro99999");
  assert.equal(resolveRazorpayPlanIdForMode("PRO", "test", "plan_dbtest", "plan_dblive", env), "plan_testpro11111");
  assert.equal(resolveRazorpayPlanIdForMode("PRO", "live", "plan_dbtest", "plan_dblive", makeEnv({})), "plan_dblive");
  assert.equal(resolveRazorpayPlanIdForMode("PRO", "test", "plan_dbtest", "plan_dblive", makeEnv({})), "plan_dbtest");
});

test("Phase 6D verifyRazorpayRefundWithApi & verifyRazorpayDisputeWithApi verify live API, reject tampering, and surface retryable 503", async () => {
  const origFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    if (url.endsWith("/refunds/rfnd_ok000001")) {
      return new Response(
        JSON.stringify({
          id: "rfnd_ok000001",
          payment_id: "pay_ok000001",
          amount: 10000,
          currency: "INR",
          status: "processed",
          speed_requested: "normal",
          speed_processed: "normal",
          acquirer_data: { arn: "ARN998877" },
          created_at: 1796985600,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/refunds/rfnd_outage01")) {
      return new Response(JSON.stringify({ error: { description: "Gateway busy" } }), { status: 503 });
    }
    if (url.endsWith("/disputes/disp_ok000001")) {
      return new Response(
        JSON.stringify({
          id: "disp_ok000001",
          payment_id: "pay_ok000001",
          amount: 29900,
          amount_deducted: 29900,
          currency: "INR",
          status: "lost",
          phase: "chargeback",
          reason_code: "fraudulent",
          respond_by: 1797072000,
          created_at: 1796985600,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (url.endsWith("/disputes/disp_outage01")) {
      return new Response(JSON.stringify({ error: { description: "Gateway timeout" } }), { status: 502 });
    }
    return new Response("{}", { status: 404 });
  }) as typeof fetch;

  try {
    // 1. Valid live-mode refund verification
    const rfOk = await verifyRazorpayRefundWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "rfnd_ok000001",
      "pay_ok000001",
      "live",
    );
    assert.equal(rfOk.ok, true);
    if (rfOk.ok) {
      assert.equal(rfOk.status, "PROCESSED");
      assert.equal(rfOk.amountMinor, 10000);
      assert.equal(rfOk.acquirerArn, "ARN998877");
    }

    // 2. Payment ID mismatch rejected
    const rfBadPay = await verifyRazorpayRefundWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "rfnd_ok000001",
      "pay_spoofed999",
      "live",
    );
    assert.equal(rfBadPay.ok, false);
    if (!rfBadPay.ok) assert.equal(rfBadPay.errorCode, "REFUND_PAYMENT_MISMATCH");

    // 3. Cross-mode key rejected before network call
    const rfWrongKey = await verifyRazorpayRefundWithApi(
      "rzp_test_1DP5mmOlF5G5ag",
      "test_secret_123456",
      "rfnd_ok000001",
      "pay_ok000001",
      "live",
    );
    assert.equal(rfWrongKey.ok, false);
    if (!rfWrongKey.ok) assert.equal(rfWrongKey.errorCode, "TEST_KEY_FORBIDDEN_IN_PRODUCTION");

    // 4. Transient 503 returns retryable: true
    const rfRetry = await verifyRazorpayRefundWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "rfnd_outage01",
      null,
      "live",
    );
    assert.equal(rfRetry.ok, false);
    if (!rfRetry.ok) {
      assert.equal(rfRetry.retryable, true);
      assert.equal(rfRetry.status, 503);
    }

    // 5. Valid live-mode dispute verification
    const dpOk = await verifyRazorpayDisputeWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "disp_ok000001",
      "pay_ok000001",
      "live",
    );
    assert.equal(dpOk.ok, true);
    if (dpOk.ok) {
      assert.equal(dpOk.status, "LOST");
      assert.equal(dpOk.amountDeductedMinor, 29900);
      assert.equal(dpOk.phase, "chargeback");
      assert.equal(dpOk.reasonCode, "fraudulent");
    }

    // 6. Dispute payment mismatch rejected & 502 returns retryable 503
    const dpBad = await verifyRazorpayDisputeWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "disp_ok000001",
      "pay_other99999",
      "live",
    );
    assert.equal(dpBad.ok, false);
    if (!dpBad.ok) assert.equal(dpBad.errorCode, "DISPUTE_PAYMENT_MISMATCH");

    const dpRetry = await verifyRazorpayDisputeWithApi(
      "rzp_live_MockProdKey1234",
      "live_secret_123456",
      "disp_outage01",
      null,
      "live",
    );
    assert.equal(dpRetry.ok, false);
    if (!dpRetry.ok) {
      assert.equal(dpRetry.retryable, true);
      assert.equal(dpRetry.status, 503);
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});
