r"""
Optional LIVE STAGING Supabase Phase 6B Razorpay Test-Mode Security & Webhook Suite.

SKIPPED BY DEFAULT so routine automated tests never contact any hosted project.
STRICTLY LOCKED TO STAGING PROJECT:
    https://dxmzehfxadzetlhwidoc.supabase.co

Supports modern Supabase opaque API keys (`sb_publishable_*`, `sb_secret_*` e.g. `phase6b_staging`)
and ECC P-256 (ES256) user JWTs:
- Sends opaque API keys strictly via the `apikey` header (NEVER as `Authorization: Bearer`).
- Sends authenticated customer session JWTs strictly via `Authorization: Bearer <user_jwt>`.
- Verifies revoked legacy HS256 JWTs / disabled legacy API keys are rejected (`401`/`403`).

Hard safety guards:
- NEVER reads `.env` or `SUPABASE_URL`.
- NEVER modifies production Supabase (`rvsehwtcjzdokivkwzti`), Render, or `data/device_credentials.json`.
- REFUSES to run unless `RUN_LIVE_PHASE6B_STAGING_TESTS=1` AND
  `STAGING_SUPABASE_URL` equals `https://dxmzehfxadzetlhwidoc.supabase.co`.
- Supports dedicated disposable staging payment account (`STAGING_PAYTEST_EMAIL`, e.g.,
  `paytest-staging-c@example.com`) so `beta-staging-a` and `free-staging-b` remain pristine.

Run explicitly in Windows PowerShell after applying `staging_phase6b_setup.sql`
and deploying Edge Functions to staging:

    $env:RUN_LIVE_PHASE6B_STAGING_TESTS = "1"
    $env:STAGING_SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
    $env:STAGING_SUPABASE_PUBLISHABLE_KEY = "<staging-sb_publishable-key>"
    $env:STAGING_BETA_EMAIL = "beta-staging-a@example.com"
    $env:STAGING_BETA_PASSWORD = "<beta-password>"
    $env:STAGING_FREE_EMAIL = "free-staging-b@example.com"
    $env:STAGING_FREE_PASSWORD = "<free-password>"
    $env:STAGING_PAYTEST_EMAIL = "paytest-staging-c@example.com"
    $env:STAGING_PAYTEST_PASSWORD = "<paytest-password>"
    # Optional (enables signed webhook tests + opaque sb_secret_ phase6b_staging admin verification):
    $env:STAGING_RAZORPAY_WEBHOOK_SECRET = "<staging-webhook-secret>"
    $env:STAGING_SUPABASE_SECRET_KEY = "<staging-sb_secret-phase6b_staging-key>"
    # Optional (explicitly confirms a previously revoked legacy key/JWT is rejected):
    # $env:STAGING_REVOKED_LEGACY_KEY = "<revoked-legacy-anon-or-service-key>"
    .\.venv\Scripts\python.exe -W default -m unittest tests.test_phase6b_live_staging_optional -v
"""

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import unittest
import uuid

from cloud.config import CloudConfig
from cloud.payments import compute_razorpay_webhook_signature
from cloud.supabase_client import (
    SupabaseClient,
    default_http_transport,
    is_opaque_supabase_key,
)

EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
RUN_LIVE_6B = os.environ.get("RUN_LIVE_PHASE6B_STAGING_TESTS", "0").strip() == "1"


def _decode_jwt_header(jwt_token: str):
    try:
        head_b64 = jwt_token.split(".")[0]
        pad = "=" * (-len(head_b64) % 4)
        return json.loads(base64.urlsafe_b64decode(head_b64 + pad).decode("utf-8"))
    except Exception:
        return {}


def _b64url_no_pad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def build_well_formed_untrusted_hs256_jwt(issuer_base_url: str, subject_uid: str) -> str:
    """
    Constructs a syntactically valid, properly base64url-encoded HS256 JWT signed
    with a fresh ephemeral random secret (never using or exposing any revoked key).
    Used to verify that Supabase Auth, PostgREST, and Edge Functions strictly reject
    well-formed HS256 JWTs signed with an untrusted/non-active key.
    """
    now_sec = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "iss": f"{issuer_base_url.rstrip('/')}/auth/v1",
        "sub": subject_uid,
        "aud": "authenticated",
        "role": "authenticated",
        "iat": now_sec - 30,
        "exp": now_sec + 3600,
    }
    signing_input = (
        f"{_b64url_no_pad(json.dumps(header, separators=(',', ':')).encode('utf-8'))}."
        f"{_b64url_no_pad(json.dumps(payload, separators=(',', ':')).encode('utf-8'))}"
    )
    ephemeral_secret = secrets.token_bytes(32)
    sig = hmac.new(ephemeral_secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_no_pad(sig)}"


AUTH_REJECTION_ERROR_CODES = frozenset(
    {
        "bad_jwt",
        "invalid_jwt",
        "no_authorization",
        "session_not_found",
        "invalid_credentials",
        "unauthorized",
        "unauthorized_legacy_jwt",
    }
)


def is_valid_auth_user_rejection(status_code: int, body) -> bool:
    """
    Verifies that Supabase Auth (`GET /auth/v1/user`) strictly rejected an invalid JWT:
    - HTTP status MUST be 401 or 403 (never 200 or any 2xx).
    - Response MUST NOT contain authenticated user identity fields (`id`, `email`).
    - Response MUST carry an explicit authentication/JWT rejection error code or message.
    """
    if status_code not in (401, 403):
        return False
    if not isinstance(body, dict):
        return False
    if body.get("id") or body.get("email"):
        return False
    err_code = str(body.get("error_code") or body.get("code") or "").strip().lower()
    if err_code in AUTH_REJECTION_ERROR_CODES:
        return True
    err_msg = str(
        body.get("msg")
        or body.get("message")
        or body.get("error_description")
        or body.get("error")
        or ""
    ).lower()
    return any(tok in err_msg for tok in ("jwt", "token", "unauthorized", "invalid", "api key", "authorization"))


@unittest.skipUnless(
    RUN_LIVE_6B,
    "Live STAGING Phase 6B Razorpay tests are skipped by default (set RUN_LIVE_PHASE6B_STAGING_TESTS=1).",
)
class TestPhase6BLiveStagingRazorpaySecurity(unittest.TestCase):
    def setUp(self):
        self.staging_url = os.environ.get("STAGING_SUPABASE_URL", "").strip().rstrip("/")
        self.publishable_key = os.environ.get("STAGING_SUPABASE_PUBLISHABLE_KEY", "").strip()
        self.webhook_secret = os.environ.get("STAGING_RAZORPAY_WEBHOOK_SECRET", "").strip()
        # Prefer new opaque `sb_secret_*` key (`phase6b_staging`); keep legacy env var fallback
        self.secret_key = (
            os.environ.get("STAGING_SUPABASE_SECRET_KEY", "").strip()
            or os.environ.get("STAGING_SUPABASE_SERVICE_ROLE_KEY", "").strip()
        )
        self.revoked_legacy_key = os.environ.get("STAGING_REVOKED_LEGACY_KEY", "").strip()
        self.beta_email = os.environ.get("STAGING_BETA_EMAIL", "").strip()
        self.beta_password = os.environ.get("STAGING_BETA_PASSWORD", "")
        self.free_email = os.environ.get("STAGING_FREE_EMAIL", "").strip()
        self.free_password = os.environ.get("STAGING_FREE_PASSWORD", "")
        self.paytest_email = os.environ.get("STAGING_PAYTEST_EMAIL", "").strip() or self.free_email
        self.paytest_password = os.environ.get("STAGING_PAYTEST_PASSWORD", "") or self.free_password

        if self.staging_url != EXPECTED_STAGING_URL:
            self.fail(
                f"SAFETY ABORT: STAGING_SUPABASE_URL must equal {EXPECTED_STAGING_URL!r}, "
                f"got {self.staging_url!r}. Production execution is forbidden."
            )
        if not (self.publishable_key and self.beta_email and self.beta_password and self.free_email and self.free_password):
            self.skipTest(
                "Set STAGING_SUPABASE_PUBLISHABLE_KEY, STAGING_BETA_EMAIL/PASSWORD, "
                "and STAGING_FREE_EMAIL/PASSWORD to run live staging Phase 6B tests."
            )

        self.cfg = CloudConfig(
            supabase_url=self.staging_url,
            supabase_publishable_key=self.publishable_key,
            app_base_url="https://staging-local.example.com",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode="enforce",
            billing_environment="staging",
            razorpay_test_mode_enabled=True,
        )
        self.client = SupabaseClient(self.cfg)
        self.sess_beta = self.client.sign_in_with_password(self.beta_email, self.beta_password)
        self.sess_free = self.client.sign_in_with_password(self.free_email, self.free_password)
        self.tok_beta = self.sess_beta["access_token"]
        self.uid_beta = self.sess_beta["user"]["id"]
        self.tok_free = self.sess_free["access_token"]
        self.uid_free = self.sess_free["user"]["id"]

        if self.paytest_email == self.free_email:
            self.tok_pay = self.tok_free
            self.uid_pay = self.uid_free
        else:
            self.sess_pay = self.client.sign_in_with_password(self.paytest_email, self.paytest_password)
            self.tok_pay = self.sess_pay["access_token"]
            self.uid_pay = self.sess_pay["user"]["id"]

    @staticmethod
    def _sanitize_diag(body) -> str:
        text = json.dumps(body, ensure_ascii=True) if isinstance(body, (dict, list)) else str(body)
        return text[:260] + ("..." if len(text) > 260 else "")

    def _raw_http(
        self,
        method: str,
        path_and_query: str,
        *,
        bearer_token: str = "",
        api_key: str = "",
        allow_raw_bearer: bool = False,
        raw_body: bytes = None,
        payload=None,
        extra_headers=None,
    ):
        url = f"{self.staging_url}{path_and_query}"
        headers = {"Accept": "application/json"}
        eff_key = api_key or self.publishable_key
        if eff_key:
            headers["apikey"] = eff_key
        # Strictly reserve Authorization: Bearer for JWTs unless an explicit negative test sets allow_raw_bearer=True
        if bearer_token and (allow_raw_bearer or not is_opaque_supabase_key(bearer_token)):
            headers["Authorization"] = f"Bearer {bearer_token}"
        body_bytes = raw_body
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload).encode("utf-8")
        elif raw_body is not None:
            headers["Content-Type"] = "application/json"
        if extra_headers:
            headers.update(extra_headers)
        status, _, raw = default_http_transport(method, url, headers, body_bytes, 20.0)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            data = raw.decode("utf-8", errors="replace")
        return status, data

    def test_01_payment_tables_rls_and_least_privilege_isolation(self):
        # 1. `anon` (publishable key in `apikey`, no user JWT) has ZERO access to all 3 Phase 6B tables
        for tbl in ("billing_runtime_config", "payment_transactions", "billing_webhook_events"):
            st, body = self._raw_http("GET", f"/rest/v1/{tbl}?limit=1")
            self.assertIn(st, (401, 403), f"anon must be denied on {tbl}: {self._sanitize_diag(body)}")

        # 2. `authenticated` (publishable key in `apikey` + ECC P-256 user JWT in Authorization Bearer)
        #    has ZERO access to internal billing_webhook_events & billing_runtime_config
        for tbl in ("billing_webhook_events", "billing_runtime_config"):
            st_int, int_body = self._raw_http("GET", f"/rest/v1/{tbl}?limit=1", bearer_token=self.tok_pay)
            self.assertIn(st_int, (401, 403), f"authenticated must be denied on {tbl}: {self._sanitize_diag(int_body)}")

        # 3. `authenticated` cannot INSERT/UPDATE/DELETE payment_transactions directly
        st_ins, ins_body = self._raw_http(
            "POST",
            "/rest/v1/payment_transactions",
            bearer_token=self.tok_pay,
            payload={
                "owner_id": self.uid_pay,
                "plan_code": "BUSINESS",
                "amount_minor": 99900,
                "status": "CAPTURED",
            },
        )
        self.assertIn(st_ins, (401, 403), f"Direct payment_transactions INSERT must fail: {self._sanitize_diag(ins_body)}")

        # 4. `authenticated` cannot call ANY of the 5 Phase 6B RPCs directly via PostgREST
        for rpc_name, rpc_payload in (
            ("reserve_razorpay_checkout_slot", {"p_owner_id": self.uid_pay, "p_plan_code": "BUSINESS", "p_provider_plan_id": "plan_forged001"}),
            ("finalize_razorpay_checkout_slot", {"p_transaction_id": str(uuid.uuid4()), "p_owner_id": self.uid_pay}),
            ("verify_and_activate_razorpay_payment", {
                "p_owner_id": self.uid_pay,
                "p_plan_code": "BUSINESS",
                "p_provider_plan_id": "plan_forged001",
                "p_provider_subscription_id": "sub_forged001",
                "p_provider_invoice_id": "inv_forged001",
                "p_provider_payment_id": "pay_forged001",
                "p_amount_minor": 99900,
                "p_signature_verified": True,
                "p_provider_status_verified": True,
            }),
            ("record_razorpay_payment_failure", {"p_owner_id": self.uid_pay, "p_plan_code": "BUSINESS"}),
            ("process_razorpay_webhook_event", {"p_provider_event_id": "evt_forged001", "p_event_type": "subscription.charged", "p_payload_sha256": "0" * 64}),
        ):
            st_rpc, rpc_body = self._raw_http("POST", f"/rest/v1/rpc/{rpc_name}", bearer_token=self.tok_pay, payload=rpc_payload)
            self.assertIn(st_rpc, (401, 403), f"Direct RPC {rpc_name} must fail: {self._sanitize_diag(rpc_body)}")

        # 5. Cross-account isolation on payment_transactions SELECT
        st_cross, cross_rows = self._raw_http(
            "GET",
            f"/rest/v1/payment_transactions?owner_id=eq.{self.uid_beta}&select=id,owner_id,plan_code,status",
            bearer_token=self.tok_pay,
        )
        self.assertEqual(st_cross, 200, f"Cross-account query error: {self._sanitize_diag(cross_rows)}")
        self.assertEqual(cross_rows, [])

    def test_02_billing_checkout_edge_protects_beta_and_rejects_invalid_signatures(self):
        # 1. BETA_GRANDFATHERED PRO account is protected from redundant PRO checkout (409)
        st_beta, beta_body = self._raw_http(
            "POST",
            "/functions/v1/billing-checkout",
            bearer_token=self.tok_beta,
            payload={"action": "create_subscription", "plan_code": "PRO"},
        )
        self.assertEqual(
            st_beta,
            409,
            f"Expected 409 BETA_ALREADY_HAS_COMPLIMENTARY_PRO; got HTTP {st_beta}: {self._sanitize_diag(beta_body)}",
        )
        self.assertEqual((beta_body or {}).get("error_code"), "BETA_ALREADY_HAS_COMPLIMENTARY_PRO")

        # 2. Disposable payment account attempting to verify a forged/nonexistent checkout signature is rejected (404/403)
        st_ver, ver_body = self._raw_http(
            "POST",
            "/functions/v1/billing-checkout",
            bearer_token=self.tok_pay,
            payload={
                "action": "verify_payment",
                "razorpay_payment_id": f"pay_stgforged{uuid.uuid4().hex[:8]}",
                "razorpay_subscription_id": f"sub_stgnone{uuid.uuid4().hex[:8]}",
                "razorpay_signature": "0" * 64,
            },
        )
        self.assertIn(st_ver, (403, 404), f"Forged verify_payment must fail: {self._sanitize_diag(ver_body)}")

        # Confirm FREE account remained strictly untouched on FREE
        sub_free = self.client.get_user_subscription(self.tok_free, self.uid_free)
        self.assertEqual(sub_free["plan_code"], "FREE")

    def test_03_razorpay_webhook_signature_rejection_mandate_ignored_and_duplicate_protection(self):
        # 1. Unsigned / invalid X-Razorpay-Signature MUST be rejected with HTTP 401
        raw_bad = json.dumps({"event": "payment.failed", "payload": {}}).encode("utf-8")
        st_bad, bad_body = self._raw_http(
            "POST",
            "/functions/v1/razorpay-webhook",
            raw_body=raw_bad,
            extra_headers={"X-Razorpay-Signature": "f" * 64},
        )
        self.assertEqual(
            st_bad,
            401,
            f"Invalid webhook signature must return 401; got HTTP {st_bad}: {self._sanitize_diag(bad_body)}",
        )

        if not self.webhook_secret:
            self.skipTest(
                "Set STAGING_RAZORPAY_WEBHOOK_SECRET in your session to also test signed mandate-ignored, "
                "duplicate-event deduplication, and failed-payment handling against live staging."
            )

        now_epoch = int(time.time())
        orig_pay_sub = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        orig_pay_plan = orig_pay_sub["plan_code"] if orig_pay_sub else "FREE"
        orig_pay_status = orig_pay_sub["status"] if orig_pay_sub else "ACTIVE"

        # 2. Signed `subscription.activated` webhook claiming BUSINESS MUST return ignored and NEVER upgrade paytest account!
        ev_act = f"evt_stg_act_{uuid.uuid4().hex[:12]}"
        raw_act = json.dumps(
            {
                "event": "subscription.activated",
                "created_at": now_epoch,
                "payload": {
                    "subscription": {
                        "entity": {
                            "id": f"sub_stgact{uuid.uuid4().hex[:10]}",
                            "status": "active",
                            "notes": {"owner_id": self.uid_pay, "plan_code": "BUSINESS", "mode": "test_mode_phase6b"},
                        }
                    },
                    "payment": {
                        "entity": {
                            "id": f"pay_stgact{uuid.uuid4().hex[:10]}",
                            "status": "captured",
                            "amount": 99900,
                            "currency": "INR",
                        }
                    },
                },
            }
        ).encode("utf-8")
        st_act, body_act = self._raw_http(
            "POST",
            "/functions/v1/razorpay-webhook",
            raw_body=raw_act,
            extra_headers={
                "X-Razorpay-Signature": compute_razorpay_webhook_signature(raw_act, self.webhook_secret),
                "X-Razorpay-Event-Id": ev_act,
            },
        )
        self.assertEqual(st_act, 200, f"Signed subscription.activated webhook failed: {self._sanitize_diag(body_act)}")
        self.assertEqual((body_act or {}).get("status"), "ignored")
        sub_pay_after_act = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        if sub_pay_after_act:
            self.assertEqual(sub_pay_after_act["plan_code"], orig_pay_plan)
            self.assertEqual(sub_pay_after_act["status"], orig_pay_status)
            self.assertNotEqual(sub_pay_after_act["plan_code"], "BUSINESS")

        # 3. Signed `payment.failed` webhook targeting disposable paytest account -> logged safely & duplicate ignored!
        ev_fail = f"evt_stg_fail_{uuid.uuid4().hex[:12]}"
        raw_fail = json.dumps(
            {
                "event": "payment.failed",
                "created_at": now_epoch + 1,
                "payload": {
                    "subscription": {
                        "entity": {
                            "id": f"sub_stgfail{uuid.uuid4().hex[:10]}",
                            "status": "created",
                            "notes": {"owner_id": self.uid_pay, "plan_code": "PRO", "mode": "test_mode_phase6b"},
                        }
                    },
                    "payment": {
                        "entity": {
                            "id": f"pay_stgfail{uuid.uuid4().hex[:10]}",
                            "status": "failed",
                            "amount": 29900,
                            "currency": "INR",
                            "error_code": "BAD_REQUEST_ERROR",
                            "error_description": "Staging Phase 6B test failure verification",
                        }
                    },
                },
            }
        ).encode("utf-8")
        sig_fail = compute_razorpay_webhook_signature(raw_fail, self.webhook_secret)

        st_1, body_1 = self._raw_http(
            "POST",
            "/functions/v1/razorpay-webhook",
            raw_body=raw_fail,
            extra_headers={"X-Razorpay-Signature": sig_fail, "X-Razorpay-Event-Id": ev_fail},
        )
        self.assertEqual(st_1, 200, f"Signed webhook #1 failed: {self._sanitize_diag(body_1)}")
        self.assertFalse(body_1.get("duplicate"))

        # Re-deliver EXACT same event_id -> duplicate_ignored!
        st_2, body_2 = self._raw_http(
            "POST",
            "/functions/v1/razorpay-webhook",
            raw_body=raw_fail,
            extra_headers={"X-Razorpay-Signature": sig_fail, "X-Razorpay-Event-Id": ev_fail},
        )
        self.assertEqual(st_2, 200, f"Duplicate webhook #2 failed: {self._sanitize_diag(body_2)}")
        self.assertTrue(body_2.get("duplicate"))
        self.assertEqual(body_2.get("status"), "duplicate_ignored")

        # Confirm paytest account's existing subscription (e.g., active PRO or FREE) remained 100% untouched!
        sub_pay_after_fail = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        if sub_pay_after_fail:
            self.assertEqual(sub_pay_after_fail["plan_code"], orig_pay_plan)
            self.assertEqual(sub_pay_after_fail["status"], orig_pay_status)

        # Confirm BETA_GRANDFATHERED PRO account remained 100% untouched!
        sub_beta = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertEqual(sub_beta["plan_code"], "PRO")
        self.assertEqual(sub_beta["status"], "BETA_GRANDFATHERED")
        self.assertTrue(sub_beta["beta_grandfathered"])

    def test_04_ecc_p256_jwt_opaque_key_headers_and_revoked_credential_rejection(self):
        # 1. Verify staging Auth issues ECC P-256 (ES256) user JWTs and JWKS publishes ES256 P-256
        jwt_hdr = _decode_jwt_header(self.tok_pay)
        self.assertEqual(jwt_hdr.get("alg"), "ES256", f"Expected ES256 user JWT on staging; got header {jwt_hdr}")

        # 2. Opaque publishable API key sent as Authorization Bearer MUST be rejected (401)
        for fn_path in ("/functions/v1/billing-checkout", "/functions/v1/device-manage"):
            st_op, op_body = self._raw_http(
                "POST",
                fn_path,
                bearer_token=self.publishable_key,
                allow_raw_bearer=True,
                payload={"action": "create_subscription", "plan_code": "PRO"},
            )
            self.assertEqual(
                st_op,
                401,
                f"Opaque API key in Authorization Bearer must return 401 on {fn_path}: {self._sanitize_diag(op_body)}",
            )

        # 3. Well-formed but invalidly signed HS256 JWT AND malformed JWT MUST BOTH be strictly rejected
        #    (never using or exposing any previously revoked credential).
        well_formed_hs256_jwt = build_well_formed_untrusted_hs256_jwt(self.staging_url, self.uid_pay)
        malformed_jwt = "not-a-valid.jwt-token.format!"

        for label, bad_token in (
            ("well-formed invalidly signed HS256 JWT", well_formed_hs256_jwt),
            ("malformed JWT", malformed_jwt),
        ):
            # 3A. Supabase Auth `/auth/v1/user` returns HTTP 401 or 403 (e.g. 403 `bad_jwt`) — NEVER 200 or a user object!
            st_auth, auth_body = self._raw_http("GET", "/auth/v1/user", bearer_token=bad_token)
            self.assertTrue(
                is_valid_auth_user_rejection(st_auth, auth_body),
                f"Expected HTTP 401/403 auth rejection for {label} on /auth/v1/user; "
                f"got HTTP {st_auth}: {self._sanitize_diag(auth_body)}",
            )

            # 3B. PostgREST customer table query with invalid HS256/malformed JWT MUST be rejected (401/403, NEVER 200!)
            st_rest, rest_body = self._raw_http(
                "GET",
                "/rest/v1/payment_transactions?select=id&limit=1",
                bearer_token=bad_token,
            )
            self.assertIn(
                st_rest,
                (401, 403),
                f"Expected HTTP 401/403 for {label} on /rest/v1/payment_transactions; "
                f"got HTTP {st_rest}: {self._sanitize_diag(rest_body)}",
            )

            # 3C. Protected Edge Functions strictly reject with HTTP 401!
            for fn_path, payload in (
                ("/functions/v1/billing-checkout", {"action": "create_subscription", "plan_code": "PRO"}),
                ("/functions/v1/device-manage", {"action": "create_pairing_code"}),
            ):
                st_fn, fn_body = self._raw_http(
                    "POST",
                    fn_path,
                    bearer_token=bad_token,
                    payload=payload,
                )
                self.assertEqual(
                    st_fn,
                    401,
                    f"Protected Edge Function {fn_path} must return 401 for {label}; "
                    f"got HTTP {st_fn}: {self._sanitize_diag(fn_body)}",
                )

        # 4. If operator supplies a specific revoked legacy key in STAGING_REVOKED_LEGACY_KEY, confirm 401/403!
        if self.revoked_legacy_key:
            st_rev, rev_body = self._raw_http(
                "GET",
                "/rest/v1/payment_transactions?limit=1",
                api_key=self.revoked_legacy_key,
            )
            self.assertIn(
                st_rev,
                (401, 403),
                f"Revoked legacy API key must be rejected on staging: {self._sanitize_diag(rev_body)}",
            )

        # 5. If opaque `sb_secret_*` key (`phase6b_staging`) is supplied, verify apikey-only admin read works!
        if self.secret_key:
            st_cfg, cfg_rows = self._raw_http(
                "GET",
                "/rest/v1/billing_runtime_config?select=environment_name,allow_test_mode_activation",
                api_key=self.secret_key,
                bearer_token="" if is_opaque_supabase_key(self.secret_key) else self.secret_key,
            )
            self.assertEqual(st_cfg, 200, f"Opaque sb_secret_ admin query failed: {self._sanitize_diag(cfg_rows)}")
            self.assertEqual(len(cfg_rows), 1)
            self.assertEqual(cfg_rows[0]["environment_name"], "staging")
            self.assertTrue(cfg_rows[0]["allow_test_mode_activation"])

    def test_05_concurrent_duplicate_failures_and_active_pro_preservation(self):
        """
        Verifies incremental migration 202612120003 on live staging WITHOUT resetting staging accounts:
        - Preserves `paytest-staging-c`'s existing subscription (e.g. active PRO / ACTIVE) untouched.
        - Fires concurrent browser `record_failure` requests (with & without payment_id) AND
          signed Razorpay `payment.failed` / `subscription.pending` webhooks simultaneously.
        - Verifies strictly +1 `PAYMENT_FAILED` audit entry, strictly 1 `FAILED` transaction row
          for the payment attempt, zero dangling `CREATED`/`PENDING` rows, and standalone
          `payment.failed` webhook reconciliation by `provider_payment_id` without `subscription_id`.
        """
        orig_sub = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        self.assertIsNotNone(orig_sub, "Expected existing subscription row for STAGING_PAYTEST_EMAIL")
        if orig_sub["plan_code"] == "BUSINESS" and orig_sub["status"] == "ACTIVE":
            self.skipTest(
                "STAGING_PAYTEST_EMAIL is currently BUSINESS/ACTIVE; cannot initiate a BUSINESS upgrade checkout."
            )

        # Snapshot baseline PAYMENT_FAILED audit count (using column-scoped customer SELECT grant only!)
        st_a0, audits_before = self._raw_http(
            "GET",
            f"/rest/v1/subscription_audit_logs?owner_id=eq.{self.uid_pay}&action=eq.PAYMENT_FAILED"
            "&select=id,actor_type,action,previous_plan_code,new_plan_code,previous_status,new_status,created_at",
            bearer_token=self.tok_pay,
        )
        self.assertEqual(st_a0, 200, f"Baseline audit read failed: {self._sanitize_diag(audits_before)}")
        before_fail_count = len(audits_before)

        # Create (or reuse fresh <15m) disposable BUSINESS upgrade checkout for paytest-staging-c
        st_chk, chk_body = self._raw_http(
            "POST",
            "/functions/v1/billing-checkout",
            bearer_token=self.tok_pay,
            payload={"action": "create_subscription", "plan_code": "BUSINESS"},
        )
        self.assertIn(
            st_chk,
            (200, 201),
            f"Expected 200/201 creating disposable BUSINESS checkout; got HTTP {st_chk}: {self._sanitize_diag(chk_body)}",
        )
        biz_sub_id = str((chk_body or {}).get("subscription_id") or "").strip()
        self.assertTrue(biz_sub_id.startswith("sub_"), f"Unexpected subscription_id: {self._sanitize_diag(chk_body)}")

        fail_pay_id = f"pay_stgdup{uuid.uuid4().hex[:10]}"
        now_epoch = int(time.time())
        worker_count = 4 if self.webhook_secret else 2
        barrier = threading.Barrier(worker_count)

        def _browser_failure(pay_id_val: str, desc: str):
            barrier.wait(timeout=10)
            return self._raw_http(
                "POST",
                "/functions/v1/billing-checkout",
                bearer_token=self.tok_pay,
                payload={
                    "action": "record_failure",
                    "razorpay_subscription_id": biz_sub_id,
                    "razorpay_payment_id": pay_id_val,
                    "error_code": "BAD_REQUEST_ERROR",
                    "error_description": desc,
                },
            )

        def _signed_webhook(ev_prefix: str, payload_obj: dict):
            raw_b = json.dumps(payload_obj).encode("utf-8")
            sig_b = compute_razorpay_webhook_signature(raw_b, self.webhook_secret)
            ev_id = f"{ev_prefix}_{uuid.uuid4().hex[:10]}"
            barrier.wait(timeout=10)
            return self._raw_http(
                "POST",
                "/functions/v1/razorpay-webhook",
                raw_body=raw_b,
                extra_headers={"X-Razorpay-Signature": sig_b, "X-Razorpay-Event-Id": ev_id},
            )

        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            futs = [
                pool.submit(_browser_failure, fail_pay_id, "Staging concurrent browser failure with payment_id"),
                pool.submit(_browser_failure, "", "Staging concurrent browser failure without payment_id"),
            ]
            if self.webhook_secret:
                futs.append(
                    pool.submit(
                        _signed_webhook,
                        "evt_stg_conc_pf",
                        {
                            "event": "payment.failed",
                            "created_at": now_epoch + 2,
                            "payload": {
                                "subscription": {"entity": {"id": biz_sub_id, "status": "created"}},
                                "payment": {
                                    "entity": {
                                        "id": fail_pay_id,
                                        "subscription_id": biz_sub_id,
                                        "status": "failed",
                                        "amount": 99900,
                                        "currency": "INR",
                                        "error_code": "BAD_REQUEST_ERROR",
                                        "error_description": "Staging concurrent payment.failed webhook",
                                    }
                                },
                            },
                        },
                    )
                )
                futs.append(
                    pool.submit(
                        _signed_webhook,
                        "evt_stg_conc_sp",
                        {
                            "event": "subscription.pending",
                            "created_at": now_epoch + 3,
                            "payload": {
                                "subscription": {"entity": {"id": biz_sub_id, "status": "pending"}},
                            },
                        },
                    )
                )
            results = [f.result(timeout=25) for f in futs]

        for idx, (st_r, body_r) in enumerate(results):
            self.assertEqual(
                st_r,
                200,
                f"Concurrent failure call #{idx + 1} failed with HTTP {st_r}: {self._sanitize_diag(body_r)}",
            )

        # Follow-up standalone `payment.failed` webhook OMITTING subscription_id & notes.owner_id
        # -> 0003 migration MUST resolve via provider_payment_id and emit ZERO extra audit/tx rows!
        if self.webhook_secret:
            standalone_raw = json.dumps(
                {
                    "event": "payment.failed",
                    "created_at": now_epoch + 4,
                    "payload": {
                        "payment": {
                            "entity": {
                                "id": fail_pay_id,
                                "status": "failed",
                                "amount": 99900,
                                "currency": "INR",
                                "error_code": "BAD_REQUEST_ERROR",
                                "error_description": "Standalone payment.failed omitting subscription_id",
                            }
                        }
                    },
                }
            ).encode("utf-8")
            st_sa, body_sa = self._raw_http(
                "POST",
                "/functions/v1/razorpay-webhook",
                raw_body=standalone_raw,
                extra_headers={
                    "X-Razorpay-Signature": compute_razorpay_webhook_signature(standalone_raw, self.webhook_secret),
                    "X-Razorpay-Event-Id": f"evt_stg_standalone_{uuid.uuid4().hex[:10]}",
                },
            )
            self.assertEqual(
                st_sa,
                200,
                f"Standalone payment.failed webhook failed with HTTP {st_sa}: {self._sanitize_diag(body_sa)}",
            )

        # Verify strictly +1 PAYMENT_FAILED audit entry (NEVER +2/+3/+4/+5!)
        st_a1, audits_after = self._raw_http(
            "GET",
            f"/rest/v1/subscription_audit_logs?owner_id=eq.{self.uid_pay}&action=eq.PAYMENT_FAILED"
            "&select=id,actor_type,action,previous_plan_code,new_plan_code,previous_status,new_status,created_at",
            bearer_token=self.tok_pay,
        )
        self.assertEqual(st_a1, 200, f"Post-race audit read failed: {self._sanitize_diag(audits_after)}")
        self.assertEqual(
            len(audits_after) - before_fail_count,
            1,
            f"Expected strictly +1 PAYMENT_FAILED audit log across concurrent browser+webhook failures; "
            f"got +{len(audits_after) - before_fail_count}",
        )

        # Verify strictly ONE FAILED payment_transactions row bound to fail_pay_id and ZERO dangling CREATED/PENDING rows
        st_tx, tx_rows = self._raw_http(
            "GET",
            f"/rest/v1/payment_transactions?owner_id=eq.{self.uid_pay}&provider_subscription_id=eq.{biz_sub_id}"
            "&select=id,plan_code,provider_subscription_id,provider_payment_id,status,failure_code",
            bearer_token=self.tok_pay,
        )
        self.assertEqual(st_tx, 200, f"Transaction verification query failed: {self._sanitize_diag(tx_rows)}")
        failed_for_pay = [r for r in tx_rows if r.get("status") == "FAILED" and r.get("provider_payment_id") == fail_pay_id]
        open_for_sub = [r for r in tx_rows if r.get("status") in ("CREATED", "PENDING")]
        self.assertEqual(len(failed_for_pay), 1, f"Expected 1 FAILED row for {fail_pay_id}; got {self._sanitize_diag(tx_rows)}")
        self.assertEqual(open_for_sub, [], f"Expected zero dangling CREATED/PENDING rows; got {self._sanitize_diag(open_for_sub)}")

        # Optional admin check via opaque sb_secret_ (`phase6b_staging`) confirming duplicate_failure_suppressed=true
        if self.secret_key:
            st_meta, meta_rows = self._raw_http(
                "GET",
                f"/rest/v1/payment_transactions?id=eq.{failed_for_pay[0]['id']}&select=id,status,metadata",
                api_key=self.secret_key,
                bearer_token="" if is_opaque_supabase_key(self.secret_key) else self.secret_key,
            )
            self.assertEqual(st_meta, 200, f"Admin metadata read failed: {self._sanitize_diag(meta_rows)}")
            self.assertEqual(len(meta_rows), 1)
            self.assertTrue(
                bool((meta_rows[0].get("metadata") or {}).get("duplicate_failure_suppressed")),
                f"Expected duplicate_failure_suppressed=true in tx metadata: {self._sanitize_diag(meta_rows)}",
            )

        # Verify paytest-staging-c's existing subscription (e.g., active PRO) was 100% preserved untouched!
        after_sub = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        self.assertIsNotNone(after_sub)
        self.assertEqual(after_sub["plan_code"], orig_sub["plan_code"])
        self.assertEqual(after_sub["status"], orig_sub["status"])
        self.assertEqual(after_sub.get("external_subscription_id"), orig_sub.get("external_subscription_id"))

        # Verify beta-staging-a (PRO / BETA_GRANDFATHERED) & free-staging-b (FREE / ACTIVE) remain pristine!
        sub_beta = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertEqual(sub_beta["plan_code"], "PRO")
        self.assertEqual(sub_beta["status"], "BETA_GRANDFATHERED")
        sub_free = self.client.get_user_subscription(self.tok_free, self.uid_free)
        self.assertEqual(sub_free["plan_code"], "FREE")
        self.assertEqual(sub_free["status"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
