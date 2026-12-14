"""
Phase 6D Step 1 — Automated Offline Regression Tests:
Dual-Mode Production Payment Architecture, Emergency Checkout Kill Switch,
Official Razorpay Refund & Dispute Handling, Tenant Isolation, CSP Scoping,
and Migration 202612120008 Static Security Verification.

All tests run strictly offline against mocked backends and isolated configurations;
zero real Razorpay API calls, zero live credentials, zero production mutations.
"""

from datetime import datetime, timedelta, timezone
import os
import re
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest.mock import patch

from app import create_app
from cloud.config import CloudConfig
from cloud.payments import (
    build_upgrade_quote,
    format_billing_notification_for_ui,
    format_payment_dispute_for_ui,
    format_payment_refund_for_ui,
    format_payment_transaction_for_ui,
    is_valid_razorpay_dispute_id,
    is_valid_razorpay_refund_id,
    validate_razorpay_key_id,
)
from cloud.security import build_windows_agent_bundle
from cloud.supabase_client import SupabaseClient, SupabaseError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIVE_KEY_MOCK = "rzp_live_MockProdKey1234"
TEST_KEY_MOCK = "rzp_test_1DP5mmOlF5G5ag"
LIVE_PLAN_PRO = "plan_livepro99999"
LIVE_PLAN_BIZ = "plan_livebiz99999"


class _MockPhase6DClient(SupabaseClient):
    """In-memory multi-tenant Supabase mock supporting live/test dual-mode, refunds, and disputes."""

    def __init__(self, config: CloudConfig, returned_key_id: str = LIVE_KEY_MOCK):
        super().__init__(config)
        self.returned_key_id = returned_key_id
        self.users: Dict[str, Dict[str, Any]] = {
            "tok-user-a": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": "live-a@example.com",
                "email_confirmed_at": "2026-12-01T00:00:00Z",
                "user_metadata": {"display_name": "Operator A"},
            },
            "tok-user-b": {
                "id": "22222222-2222-4222-8222-222222222222",
                "email": "live-b@example.com",
                "email_confirmed_at": "2026-12-01T00:00:00Z",
                "user_metadata": {"display_name": "Operator B"},
            },
        }
        self.subscriptions: Dict[str, Dict[str, Any]] = {
            "11111111-1111-4111-8111-111111111111": {
                "owner_id": "11111111-1111-4111-8111-111111111111",
                "plan_code": "FREE",
                "status": "ACTIVE",
                "beta_grandfathered": False,
                "billing_provider": "NONE",
                "provider_status": "NONE",
                "external_subscription_id": None,
                "current_period_start": None,
                "current_period_end": None,
                "next_billing_at": None,
                "cancel_at_period_end": False,
                "renewal_count": 0,
            },
            "22222222-2222-4222-8222-222222222222": {
                "owner_id": "22222222-2222-4222-8222-222222222222",
                "plan_code": "PRO",
                "status": "BETA_GRANDFATHERED",
                "beta_grandfathered": True,
                "billing_provider": "BETA_COMPLIMENTARY",
                "provider_status": "NONE",
                "external_subscription_id": None,
                "current_period_start": None,
                "current_period_end": None,
                "next_billing_at": None,
                "cancel_at_period_end": False,
                "renewal_count": 0,
            },
        }
        self.devices: List[Dict[str, Any]] = [
            {
                "id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "owner_id": "11111111-1111-4111-8111-111111111111",
                "agent_device_id": "dev-a-1",
                "label": "Workstation A",
                "status": "ACTIVE",
            }
        ]
        self.transactions: List[Dict[str, Any]] = []
        self.refunds: List[Dict[str, Any]] = []
        self.disputes: List[Dict[str, Any]] = []
        self.notifications: List[Dict[str, Any]] = []
        self.audit_logs: List[Dict[str, Any]] = []
        self.canceled_calls: List[str] = []
        self.reconcile_calls: List[str] = []

    def _uid(self, access_token: str) -> str:
        u = self.users.get(access_token)
        if not u:
            raise SupabaseError("Invalid token", status_code=401)
        return u["id"]

    def sign_in_with_password(self, email: str, password: str) -> Dict[str, Any]:
        for tok, u in self.users.items():
            if u["email"] == email:
                return {
                    "access_token": tok,
                    "refresh_token": f"ref-{tok}",
                    "expires_in": 3600,
                    "user": u,
                }
        raise SupabaseError("Invalid credentials", status_code=400)

    def get_profile(self, access_token: str, user_id: str) -> Optional[Dict[str, Any]]:
        u = self.users.get(access_token)
        return {"id": user_id, "email": u["email"], "display_name": "Op"} if u else None

    def list_subscription_plans(self, access_token: str) -> List[Dict[str, Any]]:
        self._uid(access_token)
        return [
            {
                "plan_code": "FREE",
                "display_name": "Free",
                "currency_code": "INR",
                "price_monthly_minor": 0,
                "max_active_devices": 1,
                "telemetry_retention_days": 3,
                "incident_retention_days": 7,
                "max_incidents_per_device": 10,
                "cloud_time_machine_enabled": False,
                "forensic_pdf_export_enabled": False,
                "forensic_json_export_enabled": False,
                "fleet_analytics_enabled": False,
                "is_active": True,
                "sort_order": 1,
            },
            {
                "plan_code": "PRO",
                "display_name": "Pro",
                "currency_code": "INR",
                "price_monthly_minor": 29900,
                "max_active_devices": 5,
                "telemetry_retention_days": 14,
                "incident_retention_days": 30,
                "max_incidents_per_device": 50,
                "cloud_time_machine_enabled": True,
                "forensic_pdf_export_enabled": True,
                "forensic_json_export_enabled": True,
                "fleet_analytics_enabled": False,
                "is_active": True,
                "sort_order": 2,
            },
            {
                "plan_code": "BUSINESS",
                "display_name": "Business",
                "currency_code": "INR",
                "price_monthly_minor": 99900,
                "max_active_devices": 20,
                "telemetry_retention_days": 30,
                "incident_retention_days": 90,
                "max_incidents_per_device": 200,
                "cloud_time_machine_enabled": True,
                "forensic_pdf_export_enabled": True,
                "forensic_json_export_enabled": True,
                "fleet_analytics_enabled": True,
                "is_active": True,
                "sort_order": 3,
            },
        ]

    def get_user_subscription(self, access_token: str, user_id: str) -> Optional[Dict[str, Any]]:
        uid = self._uid(access_token)
        if uid != user_id:
            return None
        return dict(self.subscriptions[uid])

    def get_entitlement_override(self, access_token: str, user_id: str) -> Optional[Dict[str, Any]]:
        self._uid(access_token)
        return None

    def list_devices(self, access_token: str) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [d for d in self.devices if d["owner_id"] == uid]

    def list_subscription_audit_logs(self, access_token: str, limit: int = 15) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [a for a in self.audit_logs if a["owner_id"] == uid][:limit]

    def list_payment_transactions(self, access_token: str, limit: int = 25) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [t for t in self.transactions if t["owner_id"] == uid][:limit]

    def list_payment_refunds(self, access_token: str, limit: int = 30) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [r for r in self.refunds if r["owner_id"] == uid][:limit]

    def list_payment_disputes(self, access_token: str, limit: int = 30) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [d for d in self.disputes if d["owner_id"] == uid][:limit]

    def list_billing_notifications(self, access_token: str, limit: int = 20) -> List[Dict[str, Any]]:
        uid = self._uid(access_token)
        return [n for n in self.notifications if n["owner_id"] == uid][:limit]

    def create_razorpay_subscription(self, access_token: str, plan_code: str) -> Dict[str, Any]:
        uid = self._uid(access_token)
        sub_id = f"sub_live{plan_code.lower()}0001"
        is_test = self.config.payment_mode == "test"
        return {
            "key_id": self.returned_key_id,
            "subscription_id": sub_id,
            "plan_code": plan_code,
            "amount_minor": 29900 if plan_code == "PRO" else 99900,
            "currency_code": "INR",
            "is_test_mode": is_test,
            "billing_mode": self.config.payment_mode,
            "reused_existing": False,
            "description": f"{plan_code} Monthly Subscription" if not is_test else f"{plan_code} Subscription (Test Mode)",
            "prefill": {"email": self.users[access_token]["email"]},
        }

    def verify_razorpay_payment(
        self,
        access_token: str,
        razorpay_payment_id: str,
        razorpay_subscription_id: str,
        razorpay_signature: str,
    ) -> Dict[str, Any]:
        uid = self._uid(access_token)
        now = datetime.now(timezone.utc)
        self.subscriptions[uid].update(
            {
                "plan_code": "PRO",
                "status": "ACTIVE",
                "billing_provider": "RAZORPAY",
                "provider_status": "ACTIVE",
                "external_subscription_id": razorpay_subscription_id,
                "current_period_start": now.isoformat().replace("+00:00", "Z"),
                "current_period_end": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
                "next_billing_at": (now + timedelta(days=30)).isoformat().replace("+00:00", "Z"),
            }
        )
        self.transactions.insert(
            0,
            {
                "id": "tx-live-0001",
                "owner_id": uid,
                "plan_code": "PRO",
                "billing_provider": "RAZORPAY",
                "is_test_mode": self.config.payment_mode == "test",
                "transaction_kind": "INITIAL",
                "provider_plan_id": LIVE_PLAN_PRO,
                "provider_subscription_id": razorpay_subscription_id,
                "provider_invoice_id": "inv_live00001",
                "provider_payment_id": razorpay_payment_id,
                "amount_minor": 29900,
                "refunded_amount_minor": 0,
                "refund_status": "NONE",
                "dispute_status": "NONE",
                "currency_code": "INR",
                "status": "CAPTURED",
                "signature_verified": True,
                "provider_status_verified": True,
                "created_at": now.isoformat().replace("+00:00", "Z"),
            },
        )
        return {
            "verified": True,
            "plan_code": "PRO",
            "subscription_status": "ACTIVE",
            "provider_payment_id": razorpay_payment_id,
            "provider_subscription_id": razorpay_subscription_id,
            "provider_invoice_id": "inv_live00001",
        }

    def record_razorpay_payment_failure(
        self,
        access_token: str,
        razorpay_subscription_id: str,
        razorpay_payment_id: str = "",
        error_code: str = "CHECKOUT_PAYMENT_FAILED",
        error_description: str = "",
    ) -> Dict[str, Any]:
        self._uid(access_token)
        return {"recorded": True, "subscription_id": razorpay_subscription_id, "error_code": error_code}

    def cancel_razorpay_subscription(
        self, access_token: str, confirm_cancel: bool = True, reason: str = ""
    ) -> Dict[str, Any]:
        uid = self._uid(access_token)
        self.canceled_calls.append(uid)
        self.subscriptions[uid]["cancel_at_period_end"] = True
        self.subscriptions[uid]["next_billing_at"] = None
        return {
            "canceled": True,
            "plan_code": self.subscriptions[uid]["plan_code"],
            "access_until": self.subscriptions[uid]["current_period_end"],
            "downgrade_target_plan_code": "FREE",
        }

    def reconcile_razorpay_subscription(self, access_token: str) -> Dict[str, Any]:
        uid = self._uid(access_token)
        self.reconcile_calls.append(uid)
        return {"reconciled": True, "actions_taken": ["already_in_sync"]}


class TestPhase6DLivePaymentsAndRefunds(unittest.TestCase):
    def _make_app(
        self,
        *,
        billing_environment: str = "production",
        live_enabled: bool = False,
        test_enabled: bool = False,
        kill_switch: bool = False,
        returned_key_id: str = LIVE_KEY_MOCK,
    ):
        cfg = CloudConfig(
            supabase_url="https://mock-phase6d.supabase.co",
            supabase_publishable_key="sb_publishable_mockPhase6DKey0001",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
            force_https=True,
            public_signup_enabled=False,
            billing_environment=billing_environment,
            razorpay_test_mode_enabled=test_enabled,
            razorpay_live_mode_enabled=live_enabled,
            billing_emergency_kill_switch=kill_switch,
            rate_limit_enabled=False,
        )
        client = _MockPhase6DClient(cfg, returned_key_id=returned_key_id)
        flask_app = create_app(
            cloud_client=client,
            app_mode="cloud_public",
            secret_key="b" * 64,
        )
        return flask_app, client

    def _login(self, test_client, email: str = "live-a@example.com") -> str:
        login_html = test_client.get("/auth/login", base_url="https://blackbox.example.com").get_data(as_text=True)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html)
        self.assertIsNotNone(m)
        res = test_client.post(
            "/auth/login",
            data={"csrf_token": m.group(1), "email": email, "password": "StrongPassword!123"},
            base_url="https://blackbox.example.com",
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        bill_html = test_client.get("/cloud/billing", base_url="https://blackbox.example.com").get_data(as_text=True)
        m2 = re.search(r'<body[^>]*data-csrf="([^"]+)"', bill_html)
        self.assertIsNotNone(m2)
        return m2.group(1)

    def test_dual_mode_config_fail_closed_defaults_and_cross_env_rejection(self):
        # 1. Production defaults: BOTH test and live DISABLED, signup DISABLED
        prod_def = CloudConfig(app_mode="cloud_public")
        self.assertEqual(prod_def.billing_environment, "production")
        self.assertFalse(prod_def.razorpay_test_mode_enabled)
        self.assertFalse(prod_def.razorpay_live_mode_enabled)
        self.assertFalse(prod_def.billing_emergency_kill_switch)
        self.assertEqual(prod_def.payment_mode, "disabled")
        self.assertFalse(prod_def.payments_active)
        self.assertFalse(prod_def.new_checkouts_allowed)
        self.assertFalse(prod_def.public_signup_enabled)

        # 2. Production with test_mode=True (even if live_mode=True!) FAILS CLOSED
        prod_mis = CloudConfig(
            app_mode="cloud_public",
            billing_environment="production",
            razorpay_test_mode_enabled=True,
            razorpay_live_mode_enabled=True,
        )
        self.assertFalse(prod_mis.razorpay_test_mode_enabled)
        self.assertFalse(prod_mis.razorpay_live_mode_enabled)
        self.assertEqual(prod_mis.payment_mode, "disabled")

        # 3. Staging with live_mode=True (even if test_mode=True!) FAILS CLOSED
        stg_mis = CloudConfig(
            app_mode="local",
            billing_environment="staging",
            razorpay_test_mode_enabled=True,
            razorpay_live_mode_enabled=True,
        )
        self.assertFalse(stg_mis.razorpay_live_mode_enabled)
        self.assertFalse(stg_mis.razorpay_test_mode_enabled)
        self.assertEqual(stg_mis.payment_mode, "disabled")

        # 4. Production default (live=False, test=False) returns 503 LIVE_PAYMENTS_DISABLED & strict CSP
        app_def, _ = self._make_app(billing_environment="production", live_enabled=False, test_enabled=False)
        c_def = app_def.test_client()
        csrf_def = self._login(c_def)
        bill_res = c_def.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertNotIn("checkout.razorpay.com", bill_res.headers.get("Content-Security-Policy", ""))
        self.assertIn("payment=()", bill_res.headers.get("Permissions-Policy", ""))
        r_chk = c_def.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_def},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_chk.status_code, 503)
        self.assertEqual(r_chk.get_json()["error_code"], "LIVE_PAYMENTS_DISABLED")

        # 5. Staging with misconfigured live_enabled=True returns 403 LIVE_PAYMENTS_BLOCKED_OUTSIDE_PRODUCTION
        app_stg_mis, _ = self._make_app(billing_environment="staging", live_enabled=True, test_enabled=False)
        c_sm = app_stg_mis.test_client()
        csrf_sm = self._login(c_sm)
        r_sm = c_sm.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_sm},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_sm.status_code, 403)
        self.assertEqual(r_sm.get_json()["error_code"], "LIVE_PAYMENTS_BLOCKED_OUTSIDE_PRODUCTION")

        # 6. Deployment templates & .env.example keep live payments & kill switch disabled by default
        for rel in ("render.yaml", "Dockerfile", ".env.example"):
            with open(os.path.join(ROOT, rel), "r", encoding="utf-8") as fh:
                txt = fh.read()
            self.assertIn("RAZORPAY_LIVE_MODE_ENABLED", txt)
            self.assertIn("BILLING_EMERGENCY_KILL_SWITCH", txt)
            self.assertIn("PUBLIC_SIGNUP_ENABLED", txt)
            self.assertNotIn("RAZORPAY_LIVE_MODE_ENABLED=true", txt.lower())

    def test_production_live_mode_checkout_csp_key_segregation_and_emergency_kill_switch(self):
        # 1. Live mode enabled in production: scoped CSP on /cloud/billing ONLY, clean live UI copy
        app_live, mock_cli = self._make_app(
            billing_environment="production",
            live_enabled=True,
            test_enabled=False,
            kill_switch=False,
            returned_key_id=LIVE_KEY_MOCK,
        )
        c = app_live.test_client()
        csrf = self._login(c)

        bill_page = c.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(bill_page.status_code, 200)
        html = bill_page.get_data(as_text=True)
        self.assertIn("RAZORPAY LIVE BILLING", html)
        self.assertNotIn("RAZORPAY TEST MODE", html)
        self.assertIn('data-payment-mode="live"', html)
        self.assertIn("https://checkout.razorpay.com/v1/checkout.js", html)
        self.assertIn("https://checkout.razorpay.com", bill_page.headers.get("Content-Security-Policy", ""))
        self.assertIn('payment=(self "https://checkout.razorpay.com"', bill_page.headers.get("Permissions-Policy", ""))

        # Other routes keep strict CSP even when live mode is active!
        pricing_res = c.get("/pricing", base_url="https://blackbox.example.com")
        self.assertNotIn("checkout.razorpay.com", pricing_res.headers.get("Content-Security-Policy", ""))
        self.assertIn("payment=()", pricing_res.headers.get("Permissions-Policy", ""))

        # 2. If backend accidentally returns a test key (rzp_test_*) in live mode -> 403 TEST_KEY_FORBIDDEN_IN_PRODUCTION!
        mock_cli.returned_key_id = TEST_KEY_MOCK
        r_bad_key = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_bad_key.status_code, 403)
        self.assertEqual(r_bad_key.get_json()["error_code"], "TEST_KEY_FORBIDDEN_IN_PRODUCTION")

        # 3. Valid rzp_live_* checkout -> verify -> activates PRO with is_test_mode=False
        mock_cli.returned_key_id = LIVE_KEY_MOCK
        r_ok = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_ok.status_code, 201)
        chk = r_ok.get_json()
        self.assertEqual(chk["key_id"], LIVE_KEY_MOCK)
        self.assertFalse(chk["is_test_mode"])

        r_ver = c.post(
            "/api/cloud/billing/checkout/verify",
            json={
                "razorpay_payment_id": "pay_livever001",
                "razorpay_subscription_id": chk["subscription_id"],
                "razorpay_signature": "a" * 64,
            },
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_ver.status_code, 200)
        b_api = c.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertTrue(b_api["payments_enabled"])
        self.assertTrue(b_api["payments_live_mode_enabled"])
        self.assertFalse(b_api["payments_test_mode_enabled"])
        self.assertEqual(b_api["payment_provider"], "RAZORPAY_LIVE")
        self.assertEqual(b_api["entitlement"]["plan_code"], "PRO")
        self.assertFalse(b_api["payment_transactions"][0]["is_test_mode"])

        # 4. Emergency Kill Switch ON in production live mode:
        #    - Drops checkout.razorpay.com from HTML & CSP!
        #    - Blocks /checkout/create with 503 BILLING_CHECKOUT_PAUSED!
        #    - Keeps /verify, /failure, /subscription/cancel, and /subscription/reconcile FULLY OPERATIONAL!
        app_paused, paused_cli = self._make_app(
            billing_environment="production",
            live_enabled=True,
            test_enabled=False,
            kill_switch=True,
            returned_key_id=LIVE_KEY_MOCK,
        )
        paused_cli.subscriptions["11111111-1111-4111-8111-111111111111"] = dict(
            mock_cli.subscriptions["11111111-1111-4111-8111-111111111111"]
        )
        cp = app_paused.test_client()
        csrf_p = self._login(cp)

        p_html_res = cp.get("/cloud/billing", base_url="https://blackbox.example.com")
        p_html = p_html_res.get_data(as_text=True)
        self.assertIn("billing-kill-switch-banner", p_html)
        self.assertNotIn("checkout.razorpay.com/v1/checkout.js", p_html)
        self.assertNotIn("checkout.razorpay.com", p_html_res.headers.get("Content-Security-Policy", ""))
        self.assertIn("btn-open-cancel-modal", p_html)
        self.assertIn("btn-reconcile-billing", p_html)

        r_pause_create = cp.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_p},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_pause_create.status_code, 503)
        self.assertEqual(r_pause_create.get_json()["error_code"], "BILLING_CHECKOUT_PAUSED")

        # Existing verify, failure, cancel, reconcile STILL SUCCEED under kill switch!
        r_p_ver = cp.post(
            "/api/cloud/billing/checkout/verify",
            json={
                "razorpay_payment_id": "pay_inflight01",
                "razorpay_subscription_id": "sub_livepro0001",
                "razorpay_signature": "b" * 64,
            },
            headers={"X-CSRF-Token": csrf_p},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_p_ver.status_code, 200)

        r_p_fail = cp.post(
            "/api/cloud/billing/checkout/failure",
            json={"razorpay_subscription_id": "sub_livepro0001", "error_code": "BAD_REQUEST"},
            headers={"X-CSRF-Token": csrf_p},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_p_fail.status_code, 200)

        r_p_can = cp.post(
            "/api/cloud/billing/subscription/cancel",
            json={"confirm_cancel": True, "reason": "Switching"},
            headers={"X-CSRF-Token": csrf_p},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_p_can.status_code, 200)
        self.assertEqual(len(paused_cli.canceled_calls), 1)

        r_p_rec = cp.post(
            "/api/cloud/billing/subscription/reconcile",
            json={},
            headers={"X-CSRF-Token": csrf_p},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_p_rec.status_code, 200)
        self.assertEqual(len(paused_cli.reconcile_calls), 1)

    def test_payment_helpers_dual_mode_key_validators_and_refund_dispute_formatters(self):
        self.assertEqual(validate_razorpay_key_id(LIVE_KEY_MOCK, expected_mode="live"), LIVE_KEY_MOCK)
        self.assertEqual(validate_razorpay_key_id(TEST_KEY_MOCK, expected_mode="test"), TEST_KEY_MOCK)

        with self.assertRaises(ValueError):
            validate_razorpay_key_id(TEST_KEY_MOCK, expected_mode="live")
        with self.assertRaises(ValueError):
            validate_razorpay_key_id(LIVE_KEY_MOCK, expected_mode="test")
        with self.assertRaises(ValueError):
            validate_razorpay_key_id(LIVE_KEY_MOCK, expected_mode="disabled")

        self.assertTrue(is_valid_razorpay_refund_id("rfnd_AbCdEf123456"))
        self.assertFalse(is_valid_razorpay_refund_id("pay_AbCdEf123456"))
        self.assertTrue(is_valid_razorpay_dispute_id("disp_AbCdEf123456"))
        self.assertFalse(is_valid_razorpay_dispute_id("rfnd_AbCdEf123456"))

        tx = format_payment_transaction_for_ui(
            {
                "id": "tx-1",
                "plan_code": "PRO",
                "is_test_mode": False,
                "amount_minor": 29900,
                "refunded_amount_minor": 10000,
                "refund_status": "PARTIAL",
                "dispute_status": "OPEN",
                "status": "PARTIALLY_REFUNDED",
                "metadata": {"secret_should_not_appear": "nope"},
            }
        )
        self.assertEqual(tx["status"], "PARTIALLY_REFUNDED")
        self.assertEqual(tx["refunded_amount_minor"], 10000)
        self.assertEqual(tx["refunded_amount_display"], "₹100")
        self.assertEqual(tx["dispute_status"], "OPEN")
        self.assertFalse(tx["is_test_mode"])
        self.assertNotIn("metadata", tx)

        rf = format_payment_refund_for_ui(
            {
                "id": "r-1",
                "provider_refund_id": "rfnd_12345678",
                "provider_payment_id": "pay_12345678",
                "amount_minor": 10000,
                "status": "PROCESSED",
                "acquirer_arn": "ARN123",
                "is_test_mode": False,
                "metadata": {"internal": True},
            }
        )
        self.assertEqual(rf["amount_display"], "₹100")
        self.assertEqual(rf["status"], "PROCESSED")
        self.assertNotIn("metadata", rf)

        dp = format_payment_dispute_for_ui(
            {
                "id": "d-1",
                "provider_dispute_id": "disp_12345678",
                "provider_payment_id": "pay_12345678",
                "amount_minor": 29900,
                "amount_deducted_minor": 29900,
                "status": "LOST",
                "phase": "chargeback",
                "reason_code": "fraudulent",
                "metadata": {"internal": True},
            }
        )
        self.assertEqual(dp["amount_deducted_display"], "₹299")
        self.assertEqual(dp["status"], "LOST")
        self.assertNotIn("metadata", dp)

        for cat in ("REFUND_PENDING", "REFUND_PARTIAL", "REFUND_FULL", "REFUND_FAILED", "DISPUTE_OPENED", "DISPUTE_WON", "DISPUTE_LOST"):
            n = format_billing_notification_for_ui({"id": "n1", "category": cat, "severity": "WARNING", "title": "T"})
            self.assertEqual(n["category"], cat)

        live_quote = build_upgrade_quote({"plan_code": "PRO", "status": "BETA_GRANDFATHERED", "beta_grandfathered": True}, {}, payment_mode="live")
        self.assertNotIn("(Test Mode)", live_quote["disclosure"])

    def test_refund_dispute_ledger_tenant_isolation_and_pre_0008_table_fallback(self):
        app, mock_cli = self._make_app(billing_environment="production", live_enabled=True)
        uid_a = "11111111-1111-4111-8111-111111111111"
        mock_cli.refunds.append(
            {
                "id": "rf-a-1",
                "owner_id": uid_a,
                "provider_refund_id": "rfnd_ownerA01",
                "provider_payment_id": "pay_ownerA01",
                "amount_minor": 10000,
                "currency_code": "INR",
                "status": "PROCESSED",
                "is_test_mode": False,
                "created_at": "2026-12-12T10:00:00Z",
            }
        )
        mock_cli.disputes.append(
            {
                "id": "dp-a-1",
                "owner_id": uid_a,
                "provider_dispute_id": "disp_ownerA01",
                "provider_payment_id": "pay_ownerA01",
                "amount_minor": 29900,
                "amount_deducted_minor": 0,
                "currency_code": "INR",
                "status": "OPEN",
                "phase": "chargeback",
                "reason_code": "general",
                "is_test_mode": False,
                "created_at": "2026-12-12T11:00:00Z",
            }
        )

        # User A sees own refund & dispute
        c_a = app.test_client()
        self._login(c_a, "live-a@example.com")
        b_a = c_a.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(len(b_a["payment_refunds"]), 1)
        self.assertEqual(b_a["payment_refunds"][0]["provider_refund_id"], "rfnd_ownerA01")
        self.assertEqual(len(b_a["payment_disputes"]), 1)
        self.assertEqual(b_a["payment_disputes"][0]["provider_dispute_id"], "disp_ownerA01")

        # User B (BETA_GRANDFATHERED) sees ZERO of User A's refunds or disputes!
        c_b = app.test_client()
        self._login(c_b, "live-b@example.com")
        b_b = c_b.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(b_b["payment_refunds"], [])
        self.assertEqual(b_b["payment_disputes"], [])
        self.assertTrue(b_b["beta_complimentary_protected"])

        # Pre-0008 fallback safety on real SupabaseClient when tables/columns aren't yet deployed
        real_cli = SupabaseClient(
            CloudConfig(
                supabase_url="https://mock.supabase.co",
                supabase_publishable_key="sb_publishable_mock0001",
            )
        )
        with patch.object(
            real_cli,
            "_request_json",
            side_effect=SupabaseError("relation does not exist", status_code=404, error_code="42P01"),
        ):
            self.assertEqual(real_cli.list_payment_refunds("eyJhbGciOiJFUzI1NiJ9.e30.sig"), [])
            self.assertEqual(real_cli.list_payment_disputes("eyJhbGciOiJFUzI1NiJ9.e30.sig"), [])

        # Missing Phase 6D columns (42703) gracefully fall back to Phase 6C columns
        calls = []

        def _fake_tx_req(method, url, **kwargs):
            calls.append(url)
            if "refunded_amount_minor" in url:
                raise SupabaseError("column payment_transactions.refunded_amount_minor does not exist", status_code=400, error_code="42703")
            return 200, {}, [{"id": "tx-legacy", "plan_code": "PRO", "amount_minor": 29900, "status": "CAPTURED"}]

        with patch.object(real_cli, "_request_json", side_effect=_fake_tx_req):
            rows = real_cli.list_payment_transactions("eyJhbGciOiJFUzI1NiJ9.e30.sig")
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(calls), 2)

    def test_phase6d_migration_0008_edge_functions_and_windows_agent_isolation(self):
        def _read(*parts: str) -> str:
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        sql8 = _read("supabase", "migrations", "202612120008_phase6d_live_payments_and_refunds.sql")
        self.assertIn("allow_live_mode_activation BOOLEAN NOT NULL DEFAULT FALSE", sql8)
        self.assertIn("emergency_checkout_kill_switch BOOLEAN NOT NULL DEFAULT FALSE", sql8)
        self.assertIn("chk_brc_no_test_in_prod", sql8)
        self.assertIn("chk_brc_no_live_outside_prod", sql8)
        self.assertIn("chk_brc_mutually_exclusive_modes", sql8)
        self.assertIn("razorpay_live_plan_id", sql8)
        self.assertIn("CREATE TABLE IF NOT EXISTS public.payment_refunds", sql8)
        self.assertIn("CREATE TABLE IF NOT EXISTS public.payment_disputes", sql8)
        self.assertIn("ALTER TABLE public.payment_refunds ENABLE ROW LEVEL SECURITY", sql8)
        self.assertIn("ALTER TABLE public.payment_refunds FORCE ROW LEVEL SECURITY", sql8)
        self.assertIn("ALTER TABLE public.payment_disputes ENABLE ROW LEVEL SECURITY", sql8)
        self.assertIn("ALTER TABLE public.payment_disputes FORCE ROW LEVEL SECURITY", sql8)
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON TABLE public.payment_refunds TO service_role;", sql8)
        self.assertIn("GRANT SELECT, INSERT, UPDATE ON TABLE public.payment_disputes TO service_role;", sql8)
        self.assertNotRegex(sql8, r"GRANT\s+[^;]*DELETE[^;]*ON TABLE public\.payment_(refunds|disputes)")
        self.assertNotIn("ALL TABLES IN SCHEMA", sql8.upper())
        self.assertNotIn("ALL FUNCTIONS IN SCHEMA", sql8.upper())

        # Edge Functions dual-mode & refund/dispute wiring checks
        chk_ts = _read("supabase", "functions", "billing-checkout", "index.ts")
        life_ts = _read("supabase", "functions", "billing-lifecycle", "index.ts")
        hook_ts = _read("supabase", "functions", "razorpay-webhook", "index.ts")
        for src in (chk_ts, life_ts, hook_ts):
            self.assertIn("assertBillingRuntimeEnv(", src)
            self.assertIn("assertRazorpayKeyForMode(", src)
            self.assertIn("resolveRazorpayCredentialsForMode(", src)
            self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", src)
            self.assertNotIn("SUPABASE_ANON_KEY", src)

        self.assertIn('assertBillingRuntimeEnv("new_checkout")', chk_ts)
        self.assertNotIn('assertBillingRuntimeEnv("new_checkout")', life_ts)
        self.assertNotIn('assertBillingRuntimeEnv("new_checkout")', hook_ts)
        self.assertIn("verifyRazorpayRefundWithApi", hook_ts)
        self.assertIn("verifyRazorpayDisputeWithApi", hook_ts)
        self.assertLess(
            hook_ts.index("verifyRazorpayWebhookSignature("),
            hook_ts.index("assertRazorpayKeyForMode("),
        )

        # Windows Agent ZIP strictly excludes cloud/payments.py and billing templates
        _, _, bundled = build_windows_agent_bundle()
        self.assertNotIn("agent_src/cloud/payments.py", bundled)
        self.assertFalse(any("razorpay" in name.lower() for name in bundled))

    def test_legal_pages_refund_policy_razorpay_and_restrict_disclosures(self):
        app, _ = self._make_app(billing_environment="production", live_enabled=False)
        c = app.test_client()

        for route in ("/privacy", "/terms", "/refund-policy"):
            res = c.get(route, base_url="https://blackbox.example.com")
            self.assertEqual(res.status_code, 200, f"{route} must return 200")
            self.assertNotIn("checkout.razorpay.com", res.headers.get("Content-Security-Policy", ""))
            self.assertIn("payment=()", res.headers.get("Permissions-Policy", ""))

        refund_html = c.get("/refund-policy", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("Refund &amp; Cancellation Policy (Draft)", refund_html)
        self.assertIn("Razorpay Standard Checkout", refund_html)
        self.assertIn("Partial Refunds", refund_html)
        self.assertIn("Full Refunds", refund_html)
        self.assertIn("Chargebacks &amp; Payment Disputes", refund_html)
        self.assertIn("BETA_GRANDFATHERED", refund_html)
        self.assertIn("TO BE COMPLETED BEFORE LAUNCH", refund_html)
        for fabricated_corp in ("Inc.", "LLC", "Pvt. Ltd.", "CIN:", "EIN:"):
            self.assertNotIn(fabricated_corp, refund_html)

        privacy_html = c.get("/privacy", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("Razorpay", privacy_html)
        self.assertIn("ON DELETE RESTRICT", privacy_html)
        self.assertIn('href="/refund-policy"', privacy_html)

        terms_html = c.get("/terms", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("Subscription Billing, Auto-Renewal, Cancellation, Refunds &amp; Disputes", terms_html)
        self.assertIn('href="/refund-policy"', terms_html)


if __name__ == "__main__":
    unittest.main()
