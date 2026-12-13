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
  assertNonProductionTestBillingEnv,
  assertRazorpayTestModeKey,
  cancelRazorpaySubscription,
  fetchRazorpaySubscriptionAndInvoices,
  hmacSha256Hex,
  sanitizeRazorpayHostedUrl,
  verifyCapturedSubscriptionChargeWithRazorpay,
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
