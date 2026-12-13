r"""
Optional LIVE STAGING Supabase Phase 6C Subscription Lifecycle Security & Reconciliation Suite.

SKIPPED BY DEFAULT so routine automated tests never contact any hosted project.
STRICTLY LOCKED TO STAGING PROJECT:
    https://dxmzehfxadzetlhwidoc.supabase.co

Hard safety guards:
- NEVER reads `.env` or `SUPABASE_URL`.
- NEVER modifies production Supabase (`rvsehwtcjzdokivkwzti`), Render, or `data/device_credentials.json`.
- REFUSES to run unless `RUN_LIVE_PHASE6C_STAGING_TESTS=1` AND
  `STAGING_SUPABASE_URL` equals `https://dxmzehfxadzetlhwidoc.supabase.co`.
- Supports opaque `sb_publishable_*` / `sb_secret_*` (`phase6b_staging`) API keys and ECC P-256 user JWTs.
- Keeps `beta-staging-a` (`PRO / BETA_GRANDFATHERED`) and `free-staging-b` (`FREE / ACTIVE`) pristine.

Run explicitly in Windows PowerShell after applying `staging_phase6c_migration_0004_0005.sql`
and deploying `billing-lifecycle`, `billing-checkout`, and `razorpay-webhook` to staging:

    $env:RUN_LIVE_PHASE6C_STAGING_TESTS = "1"
    $env:STAGING_SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
    $env:STAGING_SUPABASE_PUBLISHABLE_KEY = "<staging-sb_publishable-key>"
    $env:STAGING_BETA_EMAIL = "beta-staging-a@example.com"
    $env:STAGING_BETA_PASSWORD = "<beta-password>"
    $env:STAGING_FREE_EMAIL = "free-staging-b@example.com"
    $env:STAGING_FREE_PASSWORD = "<free-password>"
    $env:STAGING_PAYTEST_EMAIL = "paytest-staging-c@example.com"
    $env:STAGING_PAYTEST_PASSWORD = "<paytest-password>"
    $env:STAGING_RAZORPAY_WEBHOOK_SECRET = "<staging-webhook-secret>"
    $env:STAGING_SUPABASE_SECRET_KEY = "<staging-sb_secret-phase6b_staging-key>"
    .\.venv\Scripts\python.exe -W default -m unittest tests.test_phase6c_live_staging_optional -v
"""

import json
import os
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
from tests.test_phase6b_live_staging_optional import build_well_formed_untrusted_hs256_jwt

EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
RUN_LIVE_6C = os.environ.get("RUN_LIVE_PHASE6C_STAGING_TESTS", "0").strip() == "1"


@unittest.skipUnless(
    RUN_LIVE_6C,
    "Live STAGING Phase 6C lifecycle tests are skipped by default (set RUN_LIVE_PHASE6C_STAGING_TESTS=1).",
)
class TestPhase6CLiveStagingSubscriptionLifecycle(unittest.TestCase):
    def setUp(self):
        self.staging_url = os.environ.get("STAGING_SUPABASE_URL", "").strip().rstrip("/")
        self.publishable_key = os.environ.get("STAGING_SUPABASE_PUBLISHABLE_KEY", "").strip()
        self.webhook_secret = os.environ.get("STAGING_RAZORPAY_WEBHOOK_SECRET", "").strip()
        self.secret_key = (
            os.environ.get("STAGING_SUPABASE_SECRET_KEY", "").strip()
            or os.environ.get("STAGING_SUPABASE_SERVICE_ROLE_KEY", "").strip()
        )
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
                "and STAGING_FREE_EMAIL/PASSWORD to run live staging Phase 6C tests."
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

    def test_01_billing_notifications_rls_column_grants_and_phase6c_rpc_lockdown(self):
        # 1. `anon` has ZERO access to `billing_notifications`
        st_anon, anon_body = self._raw_http("GET", "/rest/v1/billing_notifications?limit=1")
        self.assertIn(st_anon, (401, 403), f"anon must be denied on billing_notifications: {self._sanitize_diag(anon_body)}")

        # 2. `authenticated` cannot INSERT or DELETE `billing_notifications`, and cannot tamper `title`/`message`
        st_ins, ins_body = self._raw_http(
            "POST",
            "/rest/v1/billing_notifications",
            bearer_token=self.tok_pay,
            payload={
                "owner_id": self.uid_pay,
                "event_key": f"forged:{uuid.uuid4().hex[:8]}",
                "category": "ACTIVATED",
                "severity": "INFO",
                "title": "Forged Alert",
                "message": "Should fail",
            },
        )
        self.assertIn(st_ins, (401, 403), f"Direct notification INSERT must fail: {self._sanitize_diag(ins_body)}")

        st_tamper, tamper_body = self._raw_http(
            "PATCH",
            f"/rest/v1/billing_notifications?owner_id=eq.{self.uid_pay}",
            bearer_token=self.tok_pay,
            payload={"title": "Tampered"},
        )
        self.assertIn(st_tamper, (401, 403), f"Direct notification title UPDATE must fail: {self._sanitize_diag(tamper_body)}")

        # 3. Cross-account isolation on `billing_notifications`
        st_cross, cross_rows = self._raw_http(
            "GET",
            f"/rest/v1/billing_notifications?owner_id=eq.{self.uid_beta}&select=id,owner_id,title",
            bearer_token=self.tok_pay,
        )
        self.assertEqual(st_cross, 200, f"Cross-account query error: {self._sanitize_diag(cross_rows)}")
        self.assertEqual(cross_rows, [])

        # 4. `authenticated` cannot read restricted external/superseded subscription IDs on user_subscriptions
        for hidden_col in ("external_subscription_id", "superseded_subscription_id"):
            st_col, col_body = self._raw_http(
                "GET",
                f"/rest/v1/user_subscriptions?owner_id=eq.{self.uid_pay}&select={hidden_col}",
                bearer_token=self.tok_pay,
            )
            self.assertIn(st_col, (401, 403), f"Column {hidden_col} must not be selectable by authenticated: {self._sanitize_diag(col_body)}")

        # 5. `authenticated` cannot call ANY Phase 6C RPC directly via PostgREST
        for rpc_name, rpc_payload in (
            ("apply_razorpay_verified_charge_v2", {"p_owner_id": self.uid_pay, "p_plan_code": "BUSINESS", "p_provider_plan_id": "plan_forged001", "p_provider_subscription_id": "sub_forged001", "p_provider_invoice_id": "inv_forged001", "p_provider_payment_id": "pay_forged001", "p_amount_minor": 99900}),
            ("schedule_razorpay_subscription_cancellation", {"p_owner_id": self.uid_pay, "p_provider_subscription_id": "sub_forged001"}),
            ("mark_superseded_subscription_canceled", {"p_owner_id": self.uid_pay, "p_superseded_subscription_id": "sub_forged001"}),
            ("sync_razorpay_subscription_snapshot", {"p_owner_id": self.uid_pay, "p_provider_subscription_id": "sub_forged001", "p_provider_status": "ACTIVE"}),
            ("expire_overdue_subscriptions", {"p_owner_id": self.uid_pay}),
            ("check_device_ingest_entitlement", {"p_owner_id": self.uid_pay, "p_device_id": "00000000-0000-0000-0000-000000000001"}),
            ("emit_billing_notification", {"p_owner_id": self.uid_pay, "p_event_key": "forged_rpc", "p_category": "ACTIVATED", "p_severity": "INFO", "p_title": "X", "p_message": "Y"}),
        ):
            st_rpc, rpc_body = self._raw_http("POST", f"/rest/v1/rpc/{rpc_name}", bearer_token=self.tok_pay, payload=rpc_payload)
            self.assertIn(st_rpc, (401, 403), f"Direct RPC {rpc_name} must fail: {self._sanitize_diag(rpc_body)}")

    def test_02_billing_lifecycle_edge_auth_confirmation_beta_protection_and_upgrade_quote(self):
        # 1. Forged HS256 JWT and opaque publishable key in Bearer MUST return 401
        bad_jwt = build_well_formed_untrusted_hs256_jwt(self.staging_url, self.uid_pay)
        for label, tok, allow_raw in (
            ("untrusted HS256 JWT", bad_jwt, False),
            ("opaque publishable key as Bearer", self.publishable_key, True),
        ):
            st_bad, body_bad = self._raw_http(
                "POST",
                "/functions/v1/billing-lifecycle",
                bearer_token=tok,
                allow_raw_bearer=allow_raw,
                payload={"action": "reconcile_subscription"},
            )
            self.assertEqual(st_bad, 401, f"Expected 401 for {label}: {self._sanitize_diag(body_bad)}")

        # 2. Missing explicit confirm_cancel=true MUST return 400 CONFIRMATION_REQUIRED
        st_nc, body_nc = self._raw_http(
            "POST",
            "/functions/v1/billing-lifecycle",
            bearer_token=self.tok_pay,
            payload={"action": "cancel_subscription", "confirm_cancel": False},
        )
        self.assertEqual(st_nc, 400, f"Expected 400 CONFIRMATION_REQUIRED: {self._sanitize_diag(body_nc)}")
        self.assertEqual((body_nc or {}).get("error_code"), "CONFIRMATION_REQUIRED")

        # 3. Complimentary BETA_GRANDFATHERED PRO account is protected from cancellation (409)
        st_beta, body_beta = self._raw_http(
            "POST",
            "/functions/v1/billing-lifecycle",
            bearer_token=self.tok_beta,
            payload={"action": "cancel_subscription", "confirm_cancel": True},
        )
        self.assertEqual(st_beta, 409, f"Expected 409 BETA_SUBSCRIPTION_NOT_BILLABLE: {self._sanitize_diag(body_beta)}")
        self.assertEqual((body_beta or {}).get("error_code"), "BETA_SUBSCRIPTION_NOT_BILLABLE")

        # 4. FREE baseline account has no active paid subscription to cancel (409)
        st_free, body_free = self._raw_http(
            "POST",
            "/functions/v1/billing-lifecycle",
            bearer_token=self.tok_free,
            payload={"action": "cancel_subscription", "confirm_cancel": True},
        )
        self.assertEqual(st_free, 409, f"Expected 409 NO_ACTIVE_PAID_SUBSCRIPTION: {self._sanitize_diag(body_free)}")
        self.assertEqual((body_free or {}).get("error_code"), "NO_ACTIVE_PAID_SUBSCRIPTION")

        # 5. Transparent upgrade_quote succeeds for non-BUSINESS accounts
        orig_pay = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        if not orig_pay or orig_pay["plan_code"] != "BUSINESS":
            st_q, body_q = self._raw_http(
                "POST",
                "/functions/v1/billing-lifecycle",
                bearer_token=self.tok_pay,
                payload={"action": "upgrade_quote"},
            )
            self.assertEqual(st_q, 200, f"upgrade_quote failed: {self._sanitize_diag(body_q)}")
            self.assertEqual(body_q.get("target_plan_code"), "BUSINESS")
            self.assertTrue(body_q.get("upi_and_card_compatible"))

    def test_03_live_reconciliation_and_lifecycle_webhook_safety(self):
        orig_pay = self.client.get_user_subscription(self.tok_pay, self.uid_pay)

        # 1. Live `reconcile_subscription` executes cleanly and preserves existing subscription
        st_rec, body_rec = self._raw_http(
            "POST",
            "/functions/v1/billing-lifecycle",
            bearer_token=self.tok_pay,
            payload={"action": "reconcile_subscription"},
        )
        self.assertEqual(st_rec, 200, f"reconcile_subscription failed: {self._sanitize_diag(body_rec)}")
        self.assertTrue((body_rec or {}).get("reconciled"))

        # 2. Signed `subscription.updated` NEVER elevates free-staging-b or paytest without verified capture
        if self.webhook_secret:
            raw_upd = json.dumps(
                {
                    "event": "subscription.updated",
                    "created_at": int(time.time()),
                    "payload": {
                        "subscription": {
                            "entity": {
                                "id": f"sub_stgupd{uuid.uuid4().hex[:10]}",
                                "status": "active",
                                "notes": {"owner_id": self.uid_pay, "plan_code": "BUSINESS", "mode": "test_mode_phase6c"},
                            }
                        }
                    },
                }
            ).encode("utf-8")
            st_u, body_u = self._raw_http(
                "POST",
                "/functions/v1/razorpay-webhook",
                raw_body=raw_upd,
                extra_headers={
                    "X-Razorpay-Signature": compute_razorpay_webhook_signature(raw_upd, self.webhook_secret),
                    "X-Razorpay-Event-Id": f"evt_stg_upd_{uuid.uuid4().hex[:10]}",
                },
            )
            self.assertEqual(st_u, 200, f"subscription.updated webhook failed: {self._sanitize_diag(body_u)}")

        after_pay = self.client.get_user_subscription(self.tok_pay, self.uid_pay)
        if orig_pay and after_pay:
            self.assertEqual(after_pay["plan_code"], orig_pay["plan_code"])

        # 3. Confirm beta-staging-a & free-staging-b remain 100% pristine!
        sub_beta = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertEqual(sub_beta["plan_code"], "PRO")
        self.assertEqual(sub_beta["status"], "BETA_GRANDFATHERED")
        sub_free = self.client.get_user_subscription(self.tok_free, self.uid_free)
        self.assertEqual(sub_free["plan_code"], "FREE")
        self.assertEqual(sub_free["status"], "ACTIVE")


if __name__ == "__main__":
    unittest.main()
