"""
Phase 6B Offline Automated Tests: Hardened Razorpay Test-Mode Subscription Payments,
Multi-Layer Production Guard, Strict Captured-Payment + Paid-Invoice + Exact-INR +
Plan + Ownership Verification, Concurrent Checkout Deduplication, Payment/Invoice
Replay Protection, Out-of-Order & Retry-Recoverable Webhooks, BETA_GRANDFATHERED
Preservation, Strict RLS/SQL Audit, & Scoped CSP/Permissions-Policy.

Uses strictly mocked Razorpay / Supabase transports (zero external network calls).
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import unittest
import urllib.parse
import uuid

import app as app_module
from cloud.config import CloudConfig
from cloud.payments import (
    compute_razorpay_subscription_signature,
    compute_razorpay_webhook_signature,
    format_payment_transaction_for_ui,
    is_valid_hex_sha256,
    is_valid_razorpay_invoice_id,
    is_valid_razorpay_payment_id,
    is_valid_razorpay_plan_id,
    is_valid_razorpay_subscription_id,
    validate_paid_plan_code,
    validate_razorpay_test_key_id,
    verify_razorpay_subscription_signature,
    verify_razorpay_webhook_signature,
)
from cloud.security import SlidingWindowRateLimiter, build_windows_agent_bundle
from cloud.subscriptions import DEFAULT_PLANS
from cloud.supabase_client import SupabaseClient, is_opaque_supabase_key

from tests.test_phase6a_subscriptions_and_security import (
    MockPhase6ASupabaseBackend,
    STRONG_TEST_SECRET,
    _extract_csrf,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_RZP_KEY_ID = "rzp_test_mockkey123456"
TEST_RZP_KEY_SECRET = "mock_test_key_secret_9876543210"
TEST_RZP_WEBHOOK_SECRET = "mock_test_webhook_secret_abcdef123456"
TEST_RZP_PLAN_IDS = {
    "PRO": "plan_test_pro_299inr",
    "BUSINESS": "plan_test_biz_999inr",
}


class MockPhase6BRazorpayBackend(MockPhase6ASupabaseBackend):
    """
    Mirrors the hardened Phase 6B PostgreSQL RPCs & Deno Edge Functions:
    - Fail-closed `billing_runtime_config` + `BILLING_ENVIRONMENT` production guard
    - Atomic checkout reservation preventing concurrent duplicate Razorpay subscriptions
    - Official Razorpay subscription signature bound to server-stored `subscription_id`
    - Strict multi-object Razorpay API verification (CAPTURED payment + PAID invoice +
      ACTIVE subscription + EXACT INR plan amount + matching plan_id + non-empty owner_id)
    - Never activates on `subscription.authenticated` or `subscription.activated`
    - Payment & captured-invoice replay protection (with failed-invoice retry support)
    - Out-of-order `last_billing_event_at` watermark & transient 503 webhook retry recovery
    """

    def __init__(self):
        super().__init__()
        self._lock = threading.Lock()
        self.billing_runtime_config = {
            "environment_name": "staging",
            "allow_test_mode_activation": True,
        }
        self.edge_billing_environment = "staging"
        self.edge_test_mode_enabled = True
        self.payment_transactions = []
        self.billing_webhook_events = {}
        self.mock_razorpay_payments = {}
        self.mock_razorpay_invoices = {}
        self.mock_razorpay_subs = {}
        self.mock_razorpay_api_outage = False
        self.razorpay_create_calls = 0
        self.rzp_key_id = TEST_RZP_KEY_ID
        self.rzp_key_secret = TEST_RZP_KEY_SECRET
        self.rzp_webhook_secret = TEST_RZP_WEBHOOK_SECRET

    def _assert_test_env_allowed(self):
        if self.edge_billing_environment not in ("staging", "development"):
            return 403, {"error": "Test-mode payments are blocked in production.", "error_code": "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION"}
        if not self.edge_test_mode_enabled:
            return 503, {"error": "Razorpay test-mode billing is disabled.", "error_code": "PAYMENTS_DISABLED"}
        if (
            self.billing_runtime_config.get("environment_name") == "production"
            or not self.billing_runtime_config.get("allow_test_mode_activation")
        ):
            return 403, {"error": "Test-mode payments are blocked in production.", "error_code": "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION"}
        return None

    def seed_valid_captured_charge(self, sub_id: str, pay_id: str, inv_id: str, *, created_at: int = 1796983500):
        """Seeds a fully valid Razorpay CAPTURED payment + PAID invoice + ACTIVE subscription."""
        sub = self.mock_razorpay_subs[sub_id]
        plan_code = sub["plan_code"]
        amt = DEFAULT_PLANS[plan_code].price_monthly_minor
        sub["status"] = "active"
        self.mock_razorpay_invoices[inv_id] = {
            "id": inv_id,
            "status": "paid",
            "subscription_id": sub_id,
            "payment_id": pay_id,
            "amount_paid": amt,
            "currency": "INR",
            "paid_at": created_at,
        }
        self.mock_razorpay_payments[pay_id] = {
            "id": pay_id,
            "status": "captured",
            "amount": amt,
            "currency": "INR",
            "invoice_id": inv_id,
            "created_at": created_at,
            "method": "upi",
        }

    def _verify_captured_charge_with_mock_rzp(self, *, pay_id, sub_id, inv_hint, expected_plan_id, expected_amt, expected_owner):
        if self.mock_razorpay_api_outage:
            return {"ok": False, "retryable": True, "status": 503, "error_code": "PROVIDER_VERIFICATION_UNAVAILABLE", "error": "Razorpay API temporarily unavailable."}

        pay = self.mock_razorpay_payments.get(pay_id)
        sub = self.mock_razorpay_subs.get(sub_id)
        if not pay or not sub:
            return {"ok": False, "retryable": False, "status": 402, "error_code": "PROVIDER_OBJECT_NOT_FOUND", "error": "Payment or subscription not found."}

        notes_owner = str((sub.get("notes") or {}).get("owner_id") or "").strip()
        if not notes_owner or notes_owner != expected_owner:
            return {"ok": False, "retryable": False, "status": 403, "error_code": "SUBSCRIPTION_OWNERSHIP_MISMATCH", "error": "Subscription ownership mismatch."}
        if str(sub.get("plan_id") or "") != expected_plan_id:
            return {"ok": False, "retryable": False, "status": 403, "error_code": "PROVIDER_PLAN_MISMATCH", "error": "Razorpay subscription plan mismatch."}
        if str(pay.get("status") or "").lower() != "captured":
            return {"ok": False, "retryable": False, "status": 402, "error_code": "PAYMENT_NOT_CAPTURED", "error": "Payment is not captured."}
        if str(sub.get("status") or "").lower() != "active":
            return {"ok": False, "retryable": False, "status": 402, "error_code": "SUBSCRIPTION_NOT_ACTIVE", "error": "Subscription is not active."}
        if str(pay.get("currency") or "").upper() != "INR" or int(pay.get("amount", -1)) != int(expected_amt):
            return {"ok": False, "retryable": False, "status": 402, "error_code": "EXACT_AMOUNT_MISMATCH", "error": "Captured payment currency or amount mismatch."}

        pay_inv = str(pay.get("invoice_id") or "").strip()
        if pay_inv and inv_hint and pay_inv != inv_hint:
            return {"ok": False, "retryable": False, "status": 403, "error_code": "INVOICE_MISMATCH", "error": "Invoice mismatch."}
        inv_id = pay_inv or (inv_hint or "")
        if not is_valid_razorpay_invoice_id(inv_id):
            return {"ok": False, "retryable": False, "status": 402, "error_code": "INVOICE_REQUIRED_FOR_ACTIVATION", "error": "Invoice required."}
        inv = self.mock_razorpay_invoices.get(inv_id)
        if (
            not inv
            or str(inv.get("status") or "").lower() != "paid"
            or str(inv.get("subscription_id") or "") != sub_id
            or (inv.get("payment_id") and str(inv.get("payment_id")) != pay_id)
            or str(inv.get("currency") or "").upper() != "INR"
            or int(inv.get("amount_paid", -1)) != int(expected_amt)
        ):
            return {"ok": False, "retryable": False, "status": 402, "error_code": "INVOICE_NOT_PAID_OR_MISMATCHED", "error": "Invoice is not paid or does not match."}

        return {
            "ok": True,
            "payment_id": pay_id,
            "subscription_id": sub_id,
            "invoice_id": inv_id,
            "plan_id": sub["plan_id"],
            "amount_minor": int(expected_amt),
            "event_ts": int(pay.get("created_at") or inv.get("paid_at") or 1796983500),
        }

    def _record_audit(self, owner_id, actor_type, action, prev_plan, new_plan, prev_status, new_status):
        self.subscription_audit_logs.append(
            {
                "id": str(uuid.uuid4()),
                "owner_id": owner_id,
                "actor_type": actor_type,
                "action": action,
                "previous_plan_code": prev_plan,
                "new_plan_code": new_plan,
                "previous_status": prev_status,
                "new_status": new_status,
                "created_at": "2026-12-11T10:00:00Z",
            }
        )

    def _activate_paid_subscription(self, owner_id, plan_code, plan_id, sub_id, inv_id, pay_id, amount_minor, event_ts, actor_type):
        expected_amt = DEFAULT_PLANS[plan_code].price_monthly_minor
        if int(amount_minor) != int(expected_amt):
            raise PermissionError("EXACT_AMOUNT_MISMATCH")

        # 1. Payment replay check across accounts/subscriptions
        existing_pay = next((t for t in self.payment_transactions if t.get("provider_payment_id") == pay_id), None)
        if existing_pay:
            if existing_pay["owner_id"] != owner_id or existing_pay.get("provider_subscription_id") != sub_id:
                raise PermissionError("PAYMENT_REPLAY_DETECTED")
            if existing_pay["status"] == "CAPTURED":
                return existing_pay["id"], True

        # 2. Captured-invoice replay check (allows retries after prior FAILED attempt on same invoice)
        existing_inv = next(
            (t for t in self.payment_transactions if t.get("provider_invoice_id") == inv_id and t["status"] == "CAPTURED"),
            None,
        )
        if existing_inv:
            if existing_inv["owner_id"] != owner_id or existing_inv.get("provider_payment_id") != pay_id:
                raise PermissionError("INVOICE_REPLAY_DETECTED")
            return existing_inv["id"], True

        tx = next(
            (
                t
                for t in reversed(self.payment_transactions)
                if t["owner_id"] == owner_id
                and t["plan_code"] == plan_code
                and t["provider_subscription_id"] == sub_id
                and not t.get("provider_payment_id")
                and t["status"] in ("CREATED", "PENDING", "AUTHENTICATED")
            ),
            None,
        )
        now_iso = "2026-12-11T10:05:00Z"
        if tx is not None:
            tx.update(
                {
                    "provider_plan_id": plan_id,
                    "provider_invoice_id": inv_id,
                    "provider_payment_id": pay_id,
                    "amount_minor": expected_amt,
                    "status": "CAPTURED",
                    "signature_verified": True,
                    "provider_status_verified": True,
                    "failure_code": "",
                    "failure_reason": "",
                    "updated_at": now_iso,
                }
            )
            tx_id = tx["id"]
        else:
            tx_id = str(uuid.uuid4())
            self.payment_transactions.append(
                {
                    "id": tx_id,
                    "owner_id": owner_id,
                    "plan_code": plan_code,
                    "billing_provider": "RAZORPAY",
                    "is_test_mode": True,
                    "provider_plan_id": plan_id,
                    "provider_subscription_id": sub_id,
                    "provider_invoice_id": inv_id,
                    "provider_payment_id": pay_id,
                    "amount_minor": expected_amt,
                    "currency_code": "INR",
                    "status": "CAPTURED",
                    "signature_verified": True,
                    "provider_status_verified": True,
                    "failure_code": "",
                    "failure_reason": "",
                    "created_at": now_iso,
                    "updated_at": now_iso,
                }
            )

        prev = self.user_subscriptions.get(owner_id)
        prev_ev_ts = prev.get("last_billing_event_ts") if prev else None
        if prev and prev_ev_ts is not None and event_ts is not None and event_ts < prev_ev_ts:
            return tx_id, False

        prev_beta = bool(prev.get("beta_grandfathered")) if prev else False
        eff_ts = max(prev_ev_ts or event_ts or 0, event_ts or 0)
        self.user_subscriptions[owner_id] = {
            "owner_id": owner_id,
            "plan_code": plan_code,
            "status": "ACTIVE",
            "beta_grandfathered": prev_beta,
            "is_test_subscription": True,
            "billing_provider": "RAZORPAY",
            "external_subscription_id": sub_id,
            "current_period_start": now_iso,
            "current_period_end": "2027-01-10T10:05:00Z",
            "last_billing_event_ts": eff_ts,
            "cancel_at_period_end": False,
            "downgrade_target_plan_code": None,
            "created_at": prev["created_at"] if prev else now_iso,
            "updated_at": now_iso,
        }
        self._record_audit(
            owner_id,
            actor_type,
            "PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED",
            prev["plan_code"] if prev else None,
            plan_code,
            prev["status"] if prev else None,
            "ACTIVE",
        )
        return tx_id, False

    def _record_failure(self, owner_id, plan_code, sub_id, inv_id, pay_id, amount_minor, fail_code, fail_reason, actor_type):
        now_iso = "2026-12-11T10:06:00Z"
        if pay_id:
            existing = next((t for t in self.payment_transactions if t.get("provider_payment_id") == pay_id), None)
            if existing:
                if existing["owner_id"] != owner_id:
                    raise PermissionError("PAYMENT_REPLAY_DETECTED")
                if existing["status"] == "CAPTURED":
                    return existing["id"], "CAPTURED"
                if existing["status"] == "FAILED":
                    # Idempotent duplicate suppression: enrich metadata/ids only, ZERO duplicate audit row!
                    existing["provider_subscription_id"] = existing.get("provider_subscription_id") or sub_id
                    existing["provider_invoice_id"] = existing.get("provider_invoice_id") or inv_id
                    existing["updated_at"] = now_iso
                    if sub_id:
                        for open_tx in self.payment_transactions:
                            if (
                                open_tx["id"] != existing["id"]
                                and open_tx["owner_id"] == owner_id
                                and open_tx.get("provider_subscription_id") == sub_id
                                and not open_tx.get("provider_payment_id")
                                and open_tx["status"] in ("CREATED", "PENDING")
                            ):
                                open_tx["status"] = "CANCELED"
                                open_tx["updated_at"] = now_iso
                    return existing["id"], "FAILED"

        tx = next(
            (
                t
                for t in reversed(self.payment_transactions)
                if t["owner_id"] == owner_id
                and sub_id
                and t["provider_subscription_id"] == sub_id
                and not t.get("provider_payment_id")
                and t["status"] in ("CREATED", "PENDING")
            ),
            None,
        )
        if tx is None and not sub_id and pay_id:
            tx = next(
                (
                    t
                    for t in reversed(self.payment_transactions)
                    if t["owner_id"] == owner_id
                    and t["plan_code"] == plan_code
                    and not t.get("provider_payment_id")
                    and t["status"] in ("CREATED", "PENDING")
                ),
                None,
            )
        if tx is None and sub_id:
            if pay_id:
                prev_unlinked = next(
                    (
                        t
                        for t in reversed(self.payment_transactions)
                        if t["owner_id"] == owner_id
                        and t["provider_subscription_id"] == sub_id
                        and not t.get("provider_payment_id")
                        and t["status"] == "FAILED"
                    ),
                    None,
                )
                if prev_unlinked is not None:
                    prev_unlinked["provider_payment_id"] = pay_id
                    prev_unlinked["provider_invoice_id"] = prev_unlinked.get("provider_invoice_id") or inv_id
                    prev_unlinked["updated_at"] = now_iso
                    return prev_unlinked["id"], "FAILED"
            else:
                prev_failed = next(
                    (
                        t
                        for t in reversed(self.payment_transactions)
                        if t["owner_id"] == owner_id
                        and t["provider_subscription_id"] == sub_id
                        and t["status"] == "FAILED"
                    ),
                    None,
                )
                if prev_failed is not None:
                    prev_failed["provider_invoice_id"] = prev_failed.get("provider_invoice_id") or inv_id
                    prev_failed["updated_at"] = now_iso
                    return prev_failed["id"], "FAILED"
        elif tx is None and not sub_id and pay_id:
            prev_unlinked_plan = next(
                (
                    t
                    for t in reversed(self.payment_transactions)
                    if t["owner_id"] == owner_id
                    and t["plan_code"] == plan_code
                    and not t.get("provider_payment_id")
                    and t["status"] == "FAILED"
                ),
                None,
            )
            if prev_unlinked_plan is not None:
                prev_unlinked_plan["provider_payment_id"] = pay_id
                prev_unlinked_plan["provider_invoice_id"] = prev_unlinked_plan.get("provider_invoice_id") or inv_id
                prev_unlinked_plan["updated_at"] = now_iso
                return prev_unlinked_plan["id"], "FAILED"
        if tx is not None:
            tx.update(
                {
                    "provider_payment_id": pay_id or tx.get("provider_payment_id"),
                    "provider_invoice_id": inv_id or tx.get("provider_invoice_id"),
                    "status": "FAILED",
                    "failure_code": fail_code,
                    "failure_reason": fail_reason,
                    "updated_at": now_iso,
                }
            )
            tx_id = tx["id"]
        else:
            tx_id = str(uuid.uuid4())
            self.payment_transactions.append(
                {
                    "id": tx_id,
                    "owner_id": owner_id,
                    "plan_code": plan_code,
                    "billing_provider": "RAZORPAY",
                    "is_test_mode": True,
                    "provider_plan_id": TEST_RZP_PLAN_IDS.get(plan_code),
                    "provider_subscription_id": sub_id,
                    "provider_invoice_id": inv_id,
                    "provider_payment_id": pay_id,
                    "amount_minor": amount_minor,
                    "currency_code": "INR",
                    "status": "FAILED",
                    "signature_verified": False,
                    "provider_status_verified": False,
                    "failure_code": fail_code,
                    "failure_reason": fail_reason,
                    "created_at": now_iso,
                    "updated_at": now_iso,
                }
            )
        cur = self.user_subscriptions.get(owner_id)
        self._record_audit(
            owner_id,
            actor_type,
            "PAYMENT_FAILED",
            cur["plan_code"] if cur else None,
            cur["plan_code"] if cur else None,
            cur["status"] if cur else None,
            cur["status"] if cur else None,
        )
        return tx_id, "FAILED"

    def deliver_webhook(self, raw_body: bytes, signature: str, event_id: str = ""):
        """Simulates POST /functions/v1/razorpay-webhook with hardened Phase 6B audit rules."""
        blocked = self._assert_test_env_allowed()
        if blocked:
            return blocked
        if not verify_razorpay_webhook_signature(raw_body, signature, self.rzp_webhook_secret):
            return 401, {"error": "Invalid Razorpay webhook signature.", "error_code": "INVALID_WEBHOOK_SIGNATURE"}

        body = json.loads(raw_body.decode("utf-8"))
        ev_type = str(body.get("event") or "").lower()
        ev_ts = int(body["created_at"]) if body.get("created_at") else None
        payload_sha = hashlib.sha256(raw_body).hexdigest()
        ev_id = event_id.strip() or f"rzp_sha_{payload_sha[:40]}"

        payload = body.get("payload") or {}
        sub_ent = (payload.get("subscription") or {}).get("entity") or {}
        pay_ent = (payload.get("payment") or {}).get("entity") or {}
        inv_ent = (payload.get("invoice") or {}).get("entity") or {}
        notes = sub_ent.get("notes") or pay_ent.get("notes") or {}

        if str(notes.get("mode") or "").lower() in ("live", "production_live") or str(notes.get("environment") or "").lower() == "production":
            return 403, {"error": "Live/production webhooks forbidden.", "error_code": "LIVE_PAYMENTS_FORBIDDEN"}

        sub_id = sub_ent.get("id") or inv_ent.get("subscription_id") or pay_ent.get("subscription_id")
        pay_id = pay_ent.get("id") or inv_ent.get("payment_id")
        inv_id = inv_ent.get("id") or pay_ent.get("invoice_id")

        with self._lock:
            existing_ev = self.billing_webhook_events.get(ev_id)
            if existing_ev and existing_ev["processing_status"] != "FAILED":
                return 200, {
                    "received": True,
                    "is_test_mode": True,
                    "provider_event_id": ev_id,
                    "duplicate": True,
                    "status": "duplicate_ignored",
                }

            # Authoritative owner & plan resolution from DB first (including payment_id fallback when sub_id omitted)
            if not sub_id and pay_id:
                by_pay = next((t for t in reversed(self.payment_transactions) if t.get("provider_payment_id") == pay_id), None)
                if by_pay and by_pay.get("provider_subscription_id"):
                    sub_id = by_pay["provider_subscription_id"]
            mapped_tx = next((t for t in reversed(self.payment_transactions) if sub_id and t.get("provider_subscription_id") == sub_id), None)
            owner_id = mapped_tx["owner_id"] if mapped_tx else notes.get("owner_id")
            plan_code = (mapped_tx["plan_code"] if mapped_tx and mapped_tx["plan_code"] in ("PRO", "BUSINESS") else (notes.get("plan_code") or "")).upper()

            # Independent Razorpay API verification for charge events BEFORE marking webhook consumed!
            verified_charge = None
            if ev_type in ("subscription.charged", "payment.captured"):
                if owner_id and plan_code in ("PRO", "BUSINESS") and sub_id and pay_id:
                    ver = self._verify_captured_charge_with_mock_rzp(
                        pay_id=pay_id,
                        sub_id=sub_id,
                        inv_hint=inv_id,
                        expected_plan_id=TEST_RZP_PLAN_IDS[plan_code],
                        expected_amt=DEFAULT_PLANS[plan_code].price_monthly_minor,
                        expected_owner=owner_id,
                    )
                    if not ver["ok"] and ver.get("retryable"):
                        return 503, {"error": ver["error"], "error_code": ver["error_code"], "retryable": True}
                    if ver["ok"]:
                        verified_charge = ver

            ev_rec = {
                "id": str(uuid.uuid4()),
                "provider_event_id": ev_id,
                "event_type": ev_type,
                "payload_sha256": payload_sha,
                "processing_status": "PROCESSED",
            }
            self.billing_webhook_events[ev_id] = ev_rec

            if ev_type in ("subscription.authenticated", "subscription.activated"):
                ev_rec["processing_status"] = "IGNORED"
            elif ev_type in ("subscription.charged", "payment.captured"):
                if verified_charge:
                    try:
                        self._activate_paid_subscription(
                            owner_id,
                            plan_code,
                            verified_charge["plan_id"],
                            verified_charge["subscription_id"],
                            verified_charge["invoice_id"],
                            verified_charge["payment_id"],
                            verified_charge["amount_minor"],
                            ev_ts or verified_charge["event_ts"],
                            "BILLING_WEBHOOK",
                        )
                    except PermissionError as exc:
                        return 409, {"error": str(exc), "error_code": str(exc)}
                else:
                    ev_rec["processing_status"] = "IGNORED"
            elif ev_type in ("payment.failed", "subscription.halted", "subscription.pending"):
                self._record_failure(
                    owner_id,
                    plan_code or "PRO",
                    sub_id,
                    inv_id,
                    pay_id,
                    int(pay_ent.get("amount") or 0),
                    str(pay_ent.get("error_code") or ev_type.upper()),
                    str(pay_ent.get("error_description") or "Payment failed"),
                    "BILLING_WEBHOOK",
                )
                cur = self.user_subscriptions.get(owner_id)
                prev_ts = cur.get("last_billing_event_ts") if cur else None
                if cur and prev_ts is not None and ev_ts is not None and ev_ts < prev_ts:
                    ev_rec["processing_status"] = "IGNORED"
                elif cur and cur.get("billing_provider") == "RAZORPAY" and cur.get("external_subscription_id") == sub_id:
                    if cur.get("beta_grandfathered"):
                        cur["plan_code"] = "PRO"
                        cur["status"] = "BETA_GRANDFATHERED"
                        cur["billing_provider"] = "BETA_COMPLIMENTARY"
                    else:
                        cur["status"] = "PAST_DUE"
                    if ev_ts is not None:
                        cur["last_billing_event_ts"] = max(prev_ts or ev_ts, ev_ts)
            elif ev_type in ("subscription.cancelled", "subscription.completed"):
                cur = self.user_subscriptions.get(owner_id)
                prev_ts = cur.get("last_billing_event_ts") if cur else None
                if cur and prev_ts is not None and ev_ts is not None and ev_ts < prev_ts:
                    ev_rec["processing_status"] = "IGNORED"
                elif cur and (not sub_id or cur.get("external_subscription_id") == sub_id):
                    if cur.get("beta_grandfathered"):
                        prev_p, prev_s = cur["plan_code"], cur["status"]
                        cur["plan_code"] = "PRO"
                        cur["status"] = "BETA_GRANDFATHERED"
                        cur["billing_provider"] = "BETA_COMPLIMENTARY"
                        self._record_audit(owner_id, "BILLING_WEBHOOK", "SUBSCRIPTION_CANCELED_BETA_RESTORED", prev_p, "PRO", prev_s, "BETA_GRANDFATHERED")
                    else:
                        prev_p, prev_s = cur["plan_code"], cur["status"]
                        cur["status"] = "CANCELED"
                        self._record_audit(owner_id, "BILLING_WEBHOOK", "SUBSCRIPTION_CANCELED", prev_p, prev_p, prev_s, "CANCELED")
                    if ev_ts is not None:
                        cur["last_billing_event_ts"] = max(prev_ts or ev_ts, ev_ts)
            else:
                ev_rec["processing_status"] = "IGNORED"

            return 200, {
                "received": True,
                "is_test_mode": True,
                "provider_event_id": ev_id,
                "duplicate": False,
                "status": ev_rec["processing_status"].lower(),
            }

    def transport(self, method, url, headers, body_bytes, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}

        if path == "/rest/v1/payment_transactions":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method != "GET":
                return self._json_resp(403, {"error": "permission denied for table payment_transactions"})
            rows = [t for t in self.payment_transactions if t["owner_id"] == uid]
            req_owner = (qs.get("owner_id") or [""])[0]
            if req_owner.startswith("eq.") and req_owner[3:] != uid:
                rows = []
            return self._json_resp(200, list(reversed(rows)))

        if path in ("/rest/v1/billing_webhook_events", "/rest/v1/billing_runtime_config"):
            return self._json_resp(403, {"error": f"permission denied for table {path.rsplit('/', 1)[-1]}"})

        if path == "/functions/v1/billing-checkout" and method == "POST":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Invalid or expired user session."})
            blocked = self._assert_test_env_allowed()
            if blocked:
                return self._json_resp(blocked[0], blocked[1])
            action = body.get("action")

            if action == "create_subscription":
                plan_code = str(body.get("plan_code") or "").upper()
                if plan_code not in ("PRO", "BUSINESS"):
                    return self._json_resp(400, {"error": "Only paid plans allowed.", "error_code": "INVALID_PLAN_CODE"})
                rzp_plan_id = TEST_RZP_PLAN_IDS[plan_code]

                with self._lock:
                    cur = self.user_subscriptions.get(uid)
                    if cur and (cur.get("beta_grandfathered") or cur.get("status") == "BETA_GRANDFATHERED") and plan_code == "PRO":
                        return self._json_resp(
                            409,
                            {"error": "Complimentary Beta PRO already active.", "error_code": "BETA_ALREADY_HAS_COMPLIMENTARY_PRO"},
                        )
                    if cur and cur.get("plan_code") == plan_code and cur.get("status") == "ACTIVE":
                        return self._json_resp(
                            409,
                            {"error": f"{plan_code} plan is already active.", "error_code": "PLAN_ALREADY_ACTIVE"},
                        )
                    existing_active = next(
                        (
                            t
                            for t in self.payment_transactions
                            if t["owner_id"] == uid and t["plan_code"] == plan_code and t["status"] in ("PENDING", "CREATED")
                        ),
                        None,
                    )
                    if existing_active:
                        if existing_active["status"] == "PENDING" or not existing_active.get("provider_subscription_id"):
                            return self._json_resp(
                                409,
                                {"error": "Checkout already in progress.", "error_code": "CHECKOUT_ALREADY_IN_PROGRESS"},
                            )
                        return self._json_resp(
                            200,
                            {
                                "is_test_mode": True,
                                "reused_existing": True,
                                "provider": "RAZORPAY",
                                "key_id": self.rzp_key_id,
                                "subscription_id": existing_active["provider_subscription_id"],
                                "transaction_id": existing_active["id"],
                                "plan_code": plan_code,
                                "plan_name": DEFAULT_PLANS[plan_code].display_name,
                                "amount_minor": existing_active["amount_minor"],
                                "currency": "INR",
                                "description": f"Digital Black Box {DEFAULT_PLANS[plan_code].display_name} (Test Mode)",
                                "prefill": {"name": "Operator", "email": self.profiles[uid]["email"]},
                            },
                        )

                    # Reserve atomic PENDING slot before creating Razorpay subscription
                    amt = DEFAULT_PLANS[plan_code].price_monthly_minor
                    tx_id = str(uuid.uuid4())
                    slot_tx = {
                        "id": tx_id,
                        "owner_id": uid,
                        "plan_code": plan_code,
                        "billing_provider": "RAZORPAY",
                        "is_test_mode": True,
                        "provider_plan_id": rzp_plan_id,
                        "provider_subscription_id": None,
                        "provider_invoice_id": None,
                        "provider_payment_id": None,
                        "amount_minor": amt,
                        "currency_code": "INR",
                        "status": "PENDING",
                        "signature_verified": False,
                        "provider_status_verified": False,
                        "failure_code": "",
                        "failure_reason": "",
                        "created_at": "2026-12-11T10:01:00Z",
                        "updated_at": "2026-12-11T10:01:00Z",
                    }
                    self.payment_transactions.append(slot_tx)

                # Simulate brief Razorpay API call outside lock (proves concurrent slot protection!)
                time.sleep(0.01)
                sub_id = f"sub_test{uuid.uuid4().hex[:12]}"
                with self._lock:
                    self.razorpay_create_calls += 1
                    slot_tx["status"] = "CREATED"
                    slot_tx["provider_subscription_id"] = sub_id
                    self.mock_razorpay_subs[sub_id] = {
                        "id": sub_id,
                        "status": "created",
                        "plan_id": rzp_plan_id,
                        "plan_code": plan_code,
                        "notes": {"owner_id": uid, "plan_code": plan_code, "mode": "test_mode_phase6b"},
                    }
                return self._json_resp(
                    201,
                    {
                        "is_test_mode": True,
                        "reused_existing": False,
                        "provider": "RAZORPAY",
                        "key_id": self.rzp_key_id,
                        "subscription_id": sub_id,
                        "transaction_id": tx_id,
                        "plan_code": plan_code,
                        "plan_name": DEFAULT_PLANS[plan_code].display_name,
                        "amount_minor": amt,
                        "currency": "INR",
                        "description": f"Digital Black Box {DEFAULT_PLANS[plan_code].display_name} (Test Mode)",
                        "prefill": {"name": "Operator", "email": self.profiles[uid]["email"]},
                    },
                )

            if action == "verify_payment":
                pay_id = str(body.get("razorpay_payment_id") or "").strip()
                sub_id = str(body.get("razorpay_subscription_id") or "").strip()
                sig = str(body.get("razorpay_signature") or "").strip()
                if not (is_valid_razorpay_payment_id(pay_id) and is_valid_razorpay_subscription_id(sub_id) and is_valid_hex_sha256(sig)):
                    return self._json_resp(400, {"error": "Invalid verification fields.", "error_code": "MISSING_OR_INVALID_VERIFICATION_FIELDS"})

                with self._lock:
                    owned_tx = next(
                        (t for t in reversed(self.payment_transactions) if t["owner_id"] == uid and t["provider_subscription_id"] == sub_id),
                        None,
                    )
                    if not owned_tx:
                        return self._json_resp(404, {"error": "Checkout transaction not found for this account.", "error_code": "CHECKOUT_NOT_FOUND"})

                    stored_sub_id = owned_tx["provider_subscription_id"]
                    expected_plan_id = TEST_RZP_PLAN_IDS[owned_tx["plan_code"]]
                    expected_amt = DEFAULT_PLANS[owned_tx["plan_code"]].price_monthly_minor

                    if not verify_razorpay_subscription_signature(pay_id, stored_sub_id, sig, self.rzp_key_secret):
                        self._record_failure(
                            uid, owned_tx["plan_code"], stored_sub_id, None, pay_id, expected_amt,
                            "INVALID_PAYMENT_SIGNATURE", "Signature mismatch", "SYSTEM",
                        )
                        return self._json_resp(403, {"error": "Payment signature verification failed.", "error_code": "INVALID_PAYMENT_SIGNATURE"})

                    ver = self._verify_captured_charge_with_mock_rzp(
                        pay_id=pay_id,
                        sub_id=stored_sub_id,
                        inv_hint=None,
                        expected_plan_id=expected_plan_id,
                        expected_amt=expected_amt,
                        expected_owner=uid,
                    )
                    if not ver["ok"]:
                        if ver.get("retryable"):
                            return self._json_resp(503, {"error": ver["error"], "error_code": ver["error_code"]})
                        self._record_failure(
                            uid, owned_tx["plan_code"], stored_sub_id, None, pay_id, expected_amt,
                            ver["error_code"], ver["error"], "SYSTEM",
                        )
                        return self._json_resp(ver["status"], {"error": ver["error"], "error_code": ver["error_code"]})

                    try:
                        tx_id, already = self._activate_paid_subscription(
                            uid, owned_tx["plan_code"], ver["plan_id"], stored_sub_id,
                            ver["invoice_id"], pay_id, ver["amount_minor"], ver["event_ts"], "SYSTEM",
                        )
                    except PermissionError as exc:
                        code = str(exc)
                        status_code = 409 if "REPLAY" in code else 402
                        return self._json_resp(status_code, {"error": code, "error_code": code})

                    return self._json_resp(
                        200,
                        {
                            "verified": True,
                            "is_test_mode": True,
                            "transaction_id": tx_id,
                            "plan_code": owned_tx["plan_code"],
                            "subscription_status": "ACTIVE",
                            "payment_status": "CAPTURED",
                            "provider_payment_id": pay_id,
                            "provider_invoice_id": ver["invoice_id"],
                            "provider_subscription_id": stored_sub_id,
                            "already_processed": already,
                        },
                    )

            if action == "record_failure":
                sub_id = str(body.get("razorpay_subscription_id") or "").strip()
                with self._lock:
                    owned_tx = next(
                        (t for t in reversed(self.payment_transactions) if t["owner_id"] == uid and t["provider_subscription_id"] == sub_id),
                        None,
                    )
                    if not owned_tx:
                        return self._json_resp(404, {"error": "Checkout transaction not found for this account."})
                    try:
                        tx_id, st = self._record_failure(
                            uid,
                            owned_tx["plan_code"],
                            sub_id,
                            None,
                            str(body.get("razorpay_payment_id") or "").strip() or None,
                            owned_tx["amount_minor"],
                            str(body.get("error_code") or "CHECKOUT_PAYMENT_FAILED"),
                            str(body.get("error_description") or "Payment failed"),
                            "SYSTEM",
                        )
                    except PermissionError as exc:
                        return self._json_resp(403, {"error": str(exc), "error_code": str(exc)})
                    return self._json_resp(200, {"recorded": True, "transaction_id": tx_id, "payment_status": st, "subscription_unchanged": True})

        return super().transport(method, url, headers, body_bytes, timeout)


class TestPhase6BRazorpayPayments(unittest.TestCase):
    def setUp(self):
        self.backend = MockPhase6BRazorpayBackend()
        self.free_user = self.backend.seed_user("free6b@example.com", "StrongPass!111", confirmed=True, display_name="Free User")
        self.beta_user = self.backend.seed_user("beta6b@example.com", "StrongPass!222", confirmed=True, display_name="Beta User")
        self.other_user = self.backend.seed_user("other6b@example.com", "StrongPass!333", confirmed=True, display_name="Other User")

        self.backend.set_subscription(self.free_user["id"], "FREE", "ACTIVE", beta_grandfathered=False)
        self.backend.set_subscription(
            self.beta_user["id"], "PRO", "BETA_GRANDFATHERED", beta_grandfathered=True, billing_provider="BETA_COMPLIMENTARY"
        )
        self.backend.set_subscription(self.other_user["id"], "FREE", "ACTIVE", beta_grandfathered=False)

    def _make_app(
        self,
        *,
        rzp_test_enabled: bool = True,
        billing_environment: str = "staging",
        enforcement_mode: str = "enforce",
    ):
        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode=enforcement_mode,
            billing_environment=billing_environment,
            razorpay_test_mode_enabled=rzp_test_enabled,
        )
        client = SupabaseClient(config=cfg, transport=self.backend.transport)
        return app_module.create_app(
            cloud_client=client,
            app_mode="cloud_public",
            secret_key=STRONG_TEST_SECRET,
            rate_limiter=SlidingWindowRateLimiter(enabled=False),
        )

    def _login(self, client, email: str, password: str) -> str:
        page = client.get("/auth/login", base_url="https://blackbox.example.com")
        csrf = _extract_csrf(page.get_data(as_text=True))
        res = client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": email, "password": password},
            base_url="https://blackbox.example.com",
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        cloud_html = client.get("/cloud/billing", base_url="https://blackbox.example.com").get_data(as_text=True)
        m = re.search(r'<body[^>]*data-csrf="([^"]+)"', cloud_html)
        self.assertIsNotNone(m)
        return m.group(1)

    def test_production_guard_blocks_test_payments_and_scopes_csp_and_permissions_policy(self):
        # 1. Default cloud_public CloudConfig defaults to billing_environment="production"
        #    and FORCES razorpay_test_mode_enabled=False even if misconfigured True!
        default_prod = CloudConfig(app_mode="cloud_public")
        self.assertEqual(default_prod.billing_environment, "production")
        self.assertFalse(default_prod.razorpay_test_mode_enabled)
        self.assertFalse(default_prod.public_signup_enabled)

        misconfigured_prod = CloudConfig(app_mode="cloud_public", razorpay_test_mode_enabled=True)
        self.assertEqual(misconfigured_prod.billing_environment, "production")
        self.assertFalse(misconfigured_prod.razorpay_test_mode_enabled)

        explicit_prod_local = CloudConfig(app_mode="local", billing_environment="production", razorpay_test_mode_enabled=True)
        self.assertFalse(explicit_prod_local.razorpay_test_mode_enabled)

        # 2. Production deployment files lock BILLING_ENVIRONMENT=production & RAZORPAY_TEST_MODE_ENABLED=false
        for rel in ("render.yaml", "Dockerfile"):
            with open(os.path.join(ROOT, rel), "r", encoding="utf-8") as fh:
                txt = fh.read()
            self.assertIn("BILLING_ENVIRONMENT", txt)
            self.assertIn("production", txt)
            self.assertIn("RAZORPAY_TEST_MODE_ENABLED", txt)
            self.assertIn("false", txt.lower())
            self.assertIn("PUBLIC_SIGNUP_ENABLED", txt)

        # 3. In production mode: ALL test checkout routes return 403 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION & strict CSP/Permissions-Policy!
        app_prod = self._make_app(rzp_test_enabled=True, billing_environment="production")
        c_prod = app_prod.test_client()
        csrf_prod = self._login(c_prod, "free6b@example.com", "StrongPass!111")

        bill_prod = c_prod.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(bill_prod.status_code, 200)
        self.assertNotIn("checkout.razorpay.com", bill_prod.headers.get("Content-Security-Policy", ""))
        self.assertIn("payment=()", bill_prod.headers.get("Permissions-Policy", ""))
        self.assertNotIn("checkout.razorpay.com", bill_prod.get_data(as_text=True))

        for ep, payload in (
            ("/api/cloud/billing/checkout/create", {"plan_code": "PRO"}),
            ("/api/cloud/billing/checkout/verify", {"razorpay_payment_id": "pay_test123456", "razorpay_subscription_id": "sub_test123456", "razorpay_signature": "a" * 64}),
            ("/api/cloud/billing/checkout/failure", {"razorpay_subscription_id": "sub_test123456"}),
        ):
            r = c_prod.post(ep, json=payload, headers={"X-CSRF-Token": csrf_prod}, base_url="https://blackbox.example.com")
            self.assertEqual(r.status_code, 403)
            self.assertEqual(r.get_json()["error_code"], "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")

        # 4. In staging mode with test mode DISABLED: returns 503 PAYMENTS_DISABLED
        app_off = self._make_app(rzp_test_enabled=False, billing_environment="staging")
        c_off = app_off.test_client()
        csrf_off = self._login(c_off, "free6b@example.com", "StrongPass!111")
        r_off = c_off.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_off},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_off.status_code, 503)
        self.assertEqual(r_off.get_json()["error_code"], "PAYMENTS_DISABLED")

        # 5. In staging mode with test mode ENABLED: Razorpay CSP & payment Permissions-Policy scoped ONLY to /cloud/billing
        app_stg = self._make_app(rzp_test_enabled=True, billing_environment="staging")
        c_stg = app_stg.test_client()
        csrf_stg = self._login(c_stg, "free6b@example.com", "StrongPass!111")
        bill_stg = c_stg.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertIn("https://checkout.razorpay.com", bill_stg.headers.get("Content-Security-Policy", ""))
        self.assertIn('payment=(self "https://checkout.razorpay.com"', bill_stg.headers.get("Permissions-Policy", ""))
        pricing_stg = c_stg.get("/pricing", base_url="https://blackbox.example.com")
        self.assertNotIn("checkout.razorpay.com", pricing_stg.headers.get("Content-Security-Policy", ""))
        self.assertIn("payment=()", pricing_stg.headers.get("Permissions-Policy", ""))
        overview_stg = c_stg.get("/cloud", base_url="https://blackbox.example.com")
        self.assertNotIn("checkout.razorpay.com", overview_stg.headers.get("Content-Security-Policy", ""))
        self.assertIn("payment=()", overview_stg.headers.get("Permissions-Policy", ""))

        # 6. Database runtime config fail-closed check (even if Flask & Edge Function envs were tampered!)
        self.backend.billing_runtime_config = {"environment_name": "production", "allow_test_mode_activation": False}
        r_db_block = c_stg.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_stg},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_db_block.status_code, 403)
        self.assertEqual(r_db_block.get_json()["error_code"], "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")

    def test_live_keys_forbidden_id_validators_and_official_subscription_signature(self):
        self.assertEqual(validate_razorpay_test_key_id(TEST_RZP_KEY_ID), TEST_RZP_KEY_ID)
        with self.assertRaises(ValueError):
            validate_razorpay_test_key_id("rzp_live_ABC1234567890")
        with self.assertRaises(ValueError):
            validate_razorpay_test_key_id("")
        self.assertEqual(validate_paid_plan_code("pro"), "PRO")
        self.assertEqual(validate_paid_plan_code("BUSINESS"), "BUSINESS")
        with self.assertRaises(ValueError):
            validate_paid_plan_code("FREE")

        self.assertTrue(is_valid_razorpay_payment_id("pay_TestPay12345"))
        self.assertFalse(is_valid_razorpay_payment_id("order_12345678"))
        self.assertTrue(is_valid_razorpay_subscription_id("sub_TestSub12345"))
        self.assertTrue(is_valid_razorpay_invoice_id("inv_TestInv12345"))
        self.assertTrue(is_valid_razorpay_plan_id("plan_TestPlan123"))
        self.assertTrue(is_valid_hex_sha256("a" * 64))
        self.assertFalse(is_valid_hex_sha256("not-a-sha256"))

        # Official Razorpay subscription signature: HMAC_SHA256(payment_id + "|" + stored_subscription_id, secret)
        sig = compute_razorpay_subscription_signature("pay_test111111", "sub_test222222", TEST_RZP_KEY_SECRET)
        self.assertTrue(verify_razorpay_subscription_signature("pay_test111111", "sub_test222222", sig, TEST_RZP_KEY_SECRET))
        # Swapping order (order_id|payment_id style) MUST fail!
        wrong_order = compute_razorpay_subscription_signature("sub_test222222", "pay_test111111", TEST_RZP_KEY_SECRET)
        self.assertFalse(verify_razorpay_subscription_signature("pay_test111111", "sub_test222222", wrong_order, TEST_RZP_KEY_SECRET))
        self.assertFalse(verify_razorpay_subscription_signature("pay_test111111", "sub_test222222", sig[:-2] + "00", TEST_RZP_KEY_SECRET))

        raw_hook = b'{"event":"subscription.charged","payload":{}}'
        hsig = compute_razorpay_webhook_signature(raw_hook, TEST_RZP_WEBHOOK_SECRET)
        self.assertTrue(verify_razorpay_webhook_signature(raw_hook, hsig, TEST_RZP_WEBHOOK_SECRET))
        self.assertFalse(verify_razorpay_webhook_signature(raw_hook + b" ", hsig, TEST_RZP_WEBHOOK_SECRET))

        # Flask checkout endpoint hard-rejects if Edge Function ever returns a live rzp_live_ key!
        self.backend.rzp_key_id = "rzp_live_forbidden99999"
        app = self._make_app(rzp_test_enabled=True)
        c = app.test_client()
        csrf = self._login(c, "free6b@example.com", "StrongPass!111")
        r_live = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_live.status_code, 403)
        self.assertEqual(r_live.get_json()["error_code"], "LIVE_PAYMENTS_FORBIDDEN")

    def test_strict_captured_payment_exact_amount_invoice_plan_and_owner_verification(self):
        app = self._make_app(rzp_test_enabled=True)
        c = app.test_client()
        csrf = self._login(c, "free6b@example.com", "StrongPass!111")

        # Missing CSRF -> 400; FREE plan checkout -> 400
        self.assertEqual(c.post("/api/cloud/billing/checkout/create", json={"plan_code": "PRO"}, base_url="https://blackbox.example.com").status_code, 400)
        self.assertEqual(c.post("/api/cloud/billing/checkout/create", json={"plan_code": "FREE"}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com").status_code, 400)

        r_create = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_create.status_code, 201)
        chk = r_create.get_json()
        sub_id = chk["subscription_id"]
        self.assertEqual(chk["amount_minor"], 29900)
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        def _verify(pay_id, sig=None):
            return c.post(
                "/api/cloud/billing/checkout/verify",
                json={
                    "razorpay_payment_id": pay_id,
                    "razorpay_subscription_id": sub_id,
                    "razorpay_signature": sig if sig is not None else compute_razorpay_subscription_signature(pay_id, sub_id, TEST_RZP_KEY_SECRET),
                },
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            )

        # Case 1: Invalid signature -> 403, stays FREE
        r1 = _verify("pay_testforged001", "0" * 64)
        self.assertEqual(r1.status_code, 403)
        self.assertEqual(r1.get_json()["error_code"], "INVALID_PAYMENT_SIGNATURE")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # Case 2: `authorized` payment (uncaptured) -> REJECTED (402 PAYMENT_NOT_CAPTURED)!
        self.backend.mock_razorpay_subs[sub_id]["status"] = "active"
        self.backend.mock_razorpay_invoices["inv_auth001"] = {"id": "inv_auth001", "status": "paid", "subscription_id": sub_id, "payment_id": "pay_testauth001", "amount_paid": 29900, "currency": "INR"}
        self.backend.mock_razorpay_payments["pay_testauth001"] = {"id": "pay_testauth001", "status": "authorized", "amount": 29900, "currency": "INR", "invoice_id": "inv_auth001"}
        r2 = _verify("pay_testauth001")
        self.assertEqual(r2.status_code, 402)
        self.assertEqual(r2.get_json()["error_code"], "PAYMENT_NOT_CAPTURED")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # Case 3: `authenticated` mandate-only subscription -> REJECTED (402 SUBSCRIPTION_NOT_ACTIVE)!
        self.backend.mock_razorpay_subs[sub_id]["status"] = "authenticated"
        self.backend.mock_razorpay_payments["pay_testmand002"] = {"id": "pay_testmand002", "status": "captured", "amount": 29900, "currency": "INR", "invoice_id": "inv_mand002"}
        self.backend.mock_razorpay_invoices["inv_mand002"] = {"id": "inv_mand002", "status": "paid", "subscription_id": sub_id, "payment_id": "pay_testmand002", "amount_paid": 29900, "currency": "INR"}
        r3 = _verify("pay_testmand002")
        self.assertEqual(r3.status_code, 402)
        self.assertEqual(r3.get_json()["error_code"], "SUBSCRIPTION_NOT_ACTIVE")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # Case 4: Underpayment (29800) AND mismatched overpayment (99900) -> REJECTED (402 EXACT_AMOUNT_MISMATCH)!
        self.backend.mock_razorpay_subs[sub_id]["status"] = "active"
        for bad_pay, bad_amt in (("pay_testunder003", 29800), ("pay_testover004", 99900)):
            self.backend.mock_razorpay_payments[bad_pay] = {"id": bad_pay, "status": "captured", "amount": bad_amt, "currency": "INR", "invoice_id": "inv_badamt001"}
            r_amt = _verify(bad_pay)
            self.assertEqual(r_amt.status_code, 402)
            self.assertEqual(r_amt.get_json()["error_code"], "EXACT_AMOUNT_MISMATCH")
            self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # Case 5: Missing invoice OR unpaid (`issued`) invoice OR invoice for wrong subscription -> REJECTED (402)!
        self.backend.mock_razorpay_payments["pay_testnoinv005"] = {"id": "pay_testnoinv005", "status": "captured", "amount": 29900, "currency": "INR"}
        self.assertEqual(_verify("pay_testnoinv005").get_json()["error_code"], "INVOICE_REQUIRED_FOR_ACTIVATION")

        self.backend.mock_razorpay_payments["pay_testunpdinv06"] = {"id": "pay_testunpdinv06", "status": "captured", "amount": 29900, "currency": "INR", "invoice_id": "inv_issued006"}
        self.backend.mock_razorpay_invoices["inv_issued006"] = {"id": "inv_issued006", "status": "issued", "subscription_id": sub_id, "payment_id": "pay_testunpdinv06", "amount_paid": 29900, "currency": "INR"}
        self.assertEqual(_verify("pay_testunpdinv06").get_json()["error_code"], "INVOICE_NOT_PAID_OR_MISMATCHED")

        self.backend.mock_razorpay_payments["pay_testwrongsub7"] = {"id": "pay_testwrongsub7", "status": "captured", "amount": 29900, "currency": "INR", "invoice_id": "inv_wrongsub07"}
        self.backend.mock_razorpay_invoices["inv_wrongsub07"] = {"id": "inv_wrongsub07", "status": "paid", "subscription_id": "sub_someoneelse99", "payment_id": "pay_testwrongsub7", "amount_paid": 29900, "currency": "INR"}
        self.assertEqual(_verify("pay_testwrongsub7").get_json()["error_code"], "INVOICE_NOT_PAID_OR_MISMATCHED")

        # Case 6: Wrong Razorpay plan_id -> REJECTED (403 PROVIDER_PLAN_MISMATCH)!
        self.backend.mock_razorpay_subs[sub_id]["plan_id"] = "plan_wrong_cheap01"
        self.backend.mock_razorpay_payments["pay_testbadplan08"] = {"id": "pay_testbadplan08", "status": "captured", "amount": 29900, "currency": "INR", "invoice_id": "inv_badplan08"}
        self.backend.mock_razorpay_invoices["inv_badplan08"] = {"id": "inv_badplan08", "status": "paid", "subscription_id": sub_id, "payment_id": "pay_testbadplan08", "amount_paid": 29900, "currency": "INR"}
        self.assertEqual(_verify("pay_testbadplan08").get_json()["error_code"], "PROVIDER_PLAN_MISMATCH")
        self.backend.mock_razorpay_subs[sub_id]["plan_id"] = TEST_RZP_PLAN_IDS["PRO"]

        # Case 7: Missing or mismatched `notes.owner_id` -> REJECTED (403 SUBSCRIPTION_OWNERSHIP_MISMATCH)!
        self.backend.mock_razorpay_subs[sub_id]["notes"] = {}
        self.assertEqual(_verify("pay_testbadplan08").get_json()["error_code"], "SUBSCRIPTION_OWNERSHIP_MISMATCH")
        self.backend.mock_razorpay_subs[sub_id]["notes"] = {"owner_id": self.other_user["id"], "plan_code": "PRO"}
        self.assertEqual(_verify("pay_testbadplan08").get_json()["error_code"], "SUBSCRIPTION_OWNERSHIP_MISMATCH")
        self.backend.mock_razorpay_subs[sub_id]["notes"] = {"owner_id": self.free_user["id"], "plan_code": "PRO"}
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # Case 8: Valid CAPTURED payment + PAID invoice + ACTIVE sub + exact 29900 INR + matching plan + owner -> ACTIVATES!
        paid_id = "pay_testcapvalid09"
        paid_inv = "inv_testcapvalid09"
        self.backend.seed_valid_captured_charge(sub_id, paid_id, paid_inv)
        r_ok = _verify(paid_id)
        self.assertEqual(r_ok.status_code, 200)
        ok_data = r_ok.get_json()
        self.assertTrue(ok_data["verified"])
        self.assertEqual(ok_data["plan_code"], "PRO")
        self.assertEqual(ok_data["payment_status"], "CAPTURED")
        self.assertEqual(ok_data["provider_invoice_id"], paid_inv)
        self.assertFalse(ok_data["already_processed"])

        # Idempotent replay of same verified payment returns already_processed=True (zero duplicate activation!)
        r_idem = _verify(paid_id)
        self.assertEqual(r_idem.status_code, 200)
        self.assertTrue(r_idem.get_json()["already_processed"])

        # Billing API reflects activated PRO plan, invoice reference, payment history, and audit log!
        b = c.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertTrue(b["payments_test_mode_enabled"])
        self.assertFalse(b["payments_enabled"])
        self.assertEqual(b["entitlement"]["plan_code"], "PRO")
        self.assertEqual(b["entitlement"]["limits"]["max_active_devices"], 5)
        self.assertTrue(any(tx["status"] == "CAPTURED" and tx["provider_invoice_id"] == paid_inv for tx in b["payment_transactions"]))
        self.assertTrue(any(lg["action"] == "PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED" for lg in b["audit_logs"]))

    def test_concurrent_checkout_prevents_duplicate_subscriptions_and_blocks_replay(self):
        app = self._make_app(rzp_test_enabled=True)
        c = app.test_client()
        csrf = self._login(c, "free6b@example.com", "StrongPass!111")

        # Extract session cookie so 6 concurrent clients authenticate as the exact same user simultaneously
        tok_free, _ = self.backend._issue_tokens(self.free_user["id"])

        def _invoke_edge_create(_idx):
            st, _, raw = self.backend.transport(
                "POST",
                "https://mockproj.supabase.co/functions/v1/billing-checkout",
                {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {tok_free}"},
                json.dumps({"action": "create_subscription", "plan_code": "PRO"}).encode("utf-8"),
                5.0,
            )
            return st, json.loads(raw.decode("utf-8"))

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_invoke_edge_create, range(6)))

        # Strictly ONE Razorpay subscription created across all 6 concurrent requests!
        self.assertEqual(self.backend.razorpay_create_calls, 1)
        self.assertEqual(len(self.backend.mock_razorpay_subs), 1)
        created_sub_id = next(iter(self.backend.mock_razorpay_subs.keys()))
        statuses = [st for st, _ in results]
        self.assertEqual(statuses.count(201), 1)
        for st, data in results:
            self.assertIn(st, (200, 201, 409))
            if st in (200, 201):
                self.assertEqual(data["subscription_id"], created_sub_id)
            else:
                self.assertEqual(data["error_code"], "CHECKOUT_ALREADY_IN_PROGRESS")

        # Subsequent sequential checkout click reuses the exact same fresh CREATED subscription (200, reused_existing=True)
        r_reuse = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_reuse.status_code, 200)
        self.assertTrue(r_reuse.get_json()["reused_existing"])
        self.assertEqual(r_reuse.get_json()["subscription_id"], created_sub_id)
        self.assertEqual(self.backend.razorpay_create_calls, 1)

        # Retry after prior FAILED attempt on the SAME invoice succeeds cleanly!
        self.backend._record_failure(
            self.free_user["id"], "PRO", created_sub_id, "inv_retryable01", "pay_firstfail01",
            29900, "PAYMENT_FAILED", "First card attempt failed", "SYSTEM",
        )
        self.backend.seed_valid_captured_charge(created_sub_id, "pay_secondok02", "inv_retryable01")
        sig_ok = compute_razorpay_subscription_signature("pay_secondok02", created_sub_id, TEST_RZP_KEY_SECRET)
        r_retry_ok = c.post(
            "/api/cloud/billing/checkout/verify",
            json={"razorpay_payment_id": "pay_secondok02", "razorpay_subscription_id": created_sub_id, "razorpay_signature": sig_ok},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_retry_ok.status_code, 200)
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "PRO")

        # Once PRO is ACTIVE, creating another PRO checkout is blocked (409 PLAN_ALREADY_ACTIVE)
        r_dup_active = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_dup_active.status_code, 409)
        self.assertEqual(r_dup_active.get_json()["error_code"], "PLAN_ALREADY_ACTIVE")

        # Cross-account payment & invoice replay protection!
        c_other = app.test_client()
        csrf_other = self._login(c_other, "other6b@example.com", "StrongPass!333")
        other_sub = c_other.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_other},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]

        # Attempt to replay free_user's captured payment OR captured invoice against other_user's subscription -> 409!
        self.backend.mock_razorpay_subs[other_sub]["status"] = "active"
        self.backend.mock_razorpay_invoices["inv_retryable01"]["subscription_id"] = other_sub
        replay_sig = compute_razorpay_subscription_signature("pay_secondok02", other_sub, TEST_RZP_KEY_SECRET)
        r_replay = c_other.post(
            "/api/cloud/billing/checkout/verify",
            json={"razorpay_payment_id": "pay_secondok02", "razorpay_subscription_id": other_sub, "razorpay_signature": replay_sig},
            headers={"X-CSRF-Token": csrf_other},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_replay.status_code, 409)
        self.assertEqual(r_replay.get_json()["error_code"], "PAYMENT_REPLAY_DETECTED")
        self.assertEqual(self.backend.user_subscriptions[self.other_user["id"]]["plan_code"], "FREE")

    def test_failed_payment_handling_and_beta_grandfathered_preservation(self):
        app = self._make_app(rzp_test_enabled=True)
        c_beta = app.test_client()
        csrf_beta = self._login(c_beta, "beta6b@example.com", "StrongPass!222")

        # 1. Existing BETA_GRANDFATHERED PRO user cannot be double-billed for PRO (409)
        r_dup_pro = c_beta.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_dup_pro.status_code, 409)
        self.assertEqual(r_dup_pro.get_json()["error_code"], "BETA_ALREADY_HAS_COMPLIMENTARY_PRO")

        # 2. Beta user starts test upgrade to BUSINESS (₹999) and payment FAILS -> complimentary PRO preserved!
        r_biz = c_beta.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_biz.status_code, 201)
        biz_sub_id = r_biz.get_json()["subscription_id"]
        self.assertEqual(r_biz.get_json()["amount_minor"], 99900)

        r_fail = c_beta.post(
            "/api/cloud/billing/checkout/failure",
            json={
                "razorpay_subscription_id": biz_sub_id,
                "razorpay_payment_id": "pay_testdeclinedbeta",
                "error_code": "BAD_REQUEST_ERROR",
                "error_description": "Card declined in test mode",
            },
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_fail.status_code, 200)
        self.assertTrue(r_fail.get_json()["subscription_unchanged"])

        sub_after = self.backend.user_subscriptions[self.beta_user["id"]]
        self.assertEqual(sub_after["plan_code"], "PRO")
        self.assertEqual(sub_after["status"], "BETA_GRANDFATHERED")
        self.assertTrue(sub_after["beta_grandfathered"])

        # 3. Verify disabled checkout button styling (not-allowed, muted, no hover/glow) & beta tooltip
        with open(os.path.join(ROOT, "static", "css", "public_site.css"), "r", encoding="utf-8") as fh:
            pub_css = fh.read()
        self.assertIn(".billing-checkout-btn:disabled", pub_css)
        self.assertIn("cursor: not-allowed;", pub_css)
        self.assertIn("box-shadow: none;", pub_css)
        self.assertIn(".pub-btn-primary:hover:not(:disabled)", pub_css)

        with open(os.path.join(ROOT, "static", "js", "cloud_billing.js"), "r", encoding="utf-8") as fh:
            bill_js = fh.read()
        self.assertIn(
            'btn.title = "Your PRO plan is already included with complimentary beta access.";',
            bill_js,
        )
        self.assertIn('btn.setAttribute("aria-disabled", "true");', bill_js)
        self.assertIn("reportedFailureKeys", bill_js)

    def test_idempotent_payment_failure_handling_and_active_paid_pro_preservation(self):
        app = self._make_app(rzp_test_enabled=True)
        c = app.test_client()
        csrf = self._login(c, "free6b@example.com", "StrongPass!111")

        # 1. Activate a real paid PRO subscription first
        pro_sub = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        self.backend.seed_valid_captured_charge(pro_sub, "pay_proactive001", "inv_proactive001", created_at=1796984000)
        pro_sig = compute_razorpay_subscription_signature("pay_proactive001", pro_sub, TEST_RZP_KEY_SECRET)
        r_pro = c.post(
            "/api/cloud/billing/checkout/verify",
            json={"razorpay_payment_id": "pay_proactive001", "razorpay_subscription_id": pro_sub, "razorpay_signature": pro_sig},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_pro.status_code, 200)
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "PRO")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["status"], "ACTIVE")

        def _failed_audit_count():
            return sum(
                1
                for lg in self.backend.subscription_audit_logs
                if lg["owner_id"] == self.free_user["id"] and lg["action"] == "PAYMENT_FAILED"
            )

        # 2. Active paid PRO user attempts BUSINESS upgrade -> payment fails across BOTH browser & webhooks!
        biz_sub_1 = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]

        # 2A. Browser Checkout callback reports failure with payment_id
        r_f1 = c.post(
            "/api/cloud/billing/checkout/failure",
            json={
                "razorpay_subscription_id": biz_sub_1,
                "razorpay_payment_id": "pay_bizfail0001",
                "error_code": "BAD_REQUEST_ERROR",
                "error_description": "Card declined in test mode",
            },
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_f1.status_code, 200)
        self.assertEqual(_failed_audit_count(), 1)

        # 2B. Duplicate browser callback for same payment -> idempotent (still 1 PAYMENT_FAILED audit!)
        r_f1_dup = c.post(
            "/api/cloud/billing/checkout/failure",
            json={
                "razorpay_subscription_id": biz_sub_1,
                "razorpay_payment_id": "pay_bizfail0001",
                "error_code": "BAD_REQUEST_ERROR",
                "error_description": "Card declined in test mode",
            },
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_f1_dup.status_code, 200)
        self.assertEqual(_failed_audit_count(), 1)

        # 2C. Razorpay `payment.failed` webhook (omitting subscription_id!) + `subscription.pending` webhook (omitting payment_id!)
        for ev_id, payload_obj in (
            (
                "evt_biz_pay_failed_1",
                {
                    "event": "payment.failed",
                    "created_at": 1796984100,
                    "payload": {
                        "payment": {
                            "entity": {
                                "id": "pay_bizfail0001",
                                "invoice_id": "inv_bizfail0001",
                                "status": "failed",
                                "amount": 99900,
                                "currency": "INR",
                                "error_code": "BAD_REQUEST_ERROR",
                            }
                        }
                    },
                },
            ),
            (
                "evt_biz_sub_pending_1",
                {
                    "event": "subscription.pending",
                    "created_at": 1796984101,
                    "payload": {"subscription": {"entity": {"id": biz_sub_1, "status": "pending"}}},
                },
            ),
        ):
            raw = json.dumps(payload_obj).encode("utf-8")
            st_w, _ = self.backend.deliver_webhook(
                raw, compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET), event_id=ev_id
            )
            self.assertEqual(st_w, 200)

        # Strictly ONE FAILED transaction & ONE PAYMENT_FAILED audit entry for biz_sub_1!
        biz1_txs = [t for t in self.backend.payment_transactions if t.get("provider_subscription_id") == biz_sub_1]
        self.assertEqual(len(biz1_txs), 1)
        self.assertEqual(biz1_txs[0]["status"], "FAILED")
        self.assertEqual(biz1_txs[0]["provider_payment_id"], "pay_bizfail0001")
        self.assertEqual(_failed_audit_count(), 1)

        # Existing active paid PRO subscription is 100% preserved untouched!
        cur_sub = self.backend.user_subscriptions[self.free_user["id"]]
        self.assertEqual(cur_sub["plan_code"], "PRO")
        self.assertEqual(cur_sub["status"], "ACTIVE")
        self.assertEqual(cur_sub["external_subscription_id"], pro_sub)

        # 3. Browser failure WITHOUT payment_id followed by webhook WITH payment_id reconciles into ONE row & ONE audit!
        biz_sub_2 = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        self.assertEqual(
            c.post(
                "/api/cloud/billing/checkout/failure",
                json={"razorpay_subscription_id": biz_sub_2, "error_code": "GATEWAY_ERROR", "error_description": "Bank timeout"},
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            ).status_code,
            200,
        )
        self.assertEqual(_failed_audit_count(), 2)

        raw_hook_2 = json.dumps(
            {
                "event": "payment.failed",
                "created_at": 1796984200,
                "payload": {
                    "subscription": {"entity": {"id": biz_sub_2, "status": "created"}},
                    "payment": {"entity": {"id": "pay_bizfail0002", "subscription_id": biz_sub_2, "status": "failed", "amount": 99900, "currency": "INR"}},
                },
            }
        ).encode("utf-8")
        st_w2, _ = self.backend.deliver_webhook(
            raw_hook_2, compute_razorpay_webhook_signature(raw_hook_2, TEST_RZP_WEBHOOK_SECRET), event_id="evt_biz_pay_failed_2"
        )
        self.assertEqual(st_w2, 200)
        biz2_txs = [t for t in self.backend.payment_transactions if t.get("provider_subscription_id") == biz_sub_2]
        self.assertEqual(len(biz2_txs), 1)
        self.assertEqual(biz2_txs[0]["provider_payment_id"], "pay_bizfail0002")
        self.assertEqual(_failed_audit_count(), 2)

        # 4. Distinct second failed payment attempt on biz_sub_2 IS accurately logged once
        raw_hook_3 = json.dumps(
            {
                "event": "payment.failed",
                "created_at": 1796984250,
                "payload": {
                    "subscription": {"entity": {"id": biz_sub_2, "status": "created"}},
                    "payment": {"entity": {"id": "pay_bizfail0003", "subscription_id": biz_sub_2, "status": "failed", "amount": 99900, "currency": "INR"}},
                },
            }
        ).encode("utf-8")
        self.backend.deliver_webhook(
            raw_hook_3, compute_razorpay_webhook_signature(raw_hook_3, TEST_RZP_WEBHOOK_SECRET), event_id="evt_biz_pay_failed_3"
        )
        self.assertEqual(_failed_audit_count(), 3)

        # 5. CONCURRENT race: 6 simultaneous browser + webhook duplicate failures on one BUSINESS upgrade checkout
        #    MUST serialize cleanly to strictly ONE FAILED transaction, strictly ONE PAYMENT_FAILED audit entry,
        #    ZERO dangling CREATED rows, and 100% preservation of the active paid PRO subscription!
        biz_sub_race = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        before_race_audits = _failed_audit_count()
        race_pay_id = "pay_bizrace0004"
        barrier = threading.Barrier(6)

        def _browser_fail(pay_id_val):
            tc = app.test_client()
            c_csrf = self._login(tc, "free6b@example.com", "StrongPass!111")
            barrier.wait(timeout=5)
            resp = tc.post(
                "/api/cloud/billing/checkout/failure",
                json={
                    "razorpay_subscription_id": biz_sub_race,
                    "razorpay_payment_id": pay_id_val,
                    "error_code": "BAD_REQUEST_ERROR",
                    "error_description": "Concurrent browser payment failure",
                },
                headers={"X-CSRF-Token": c_csrf},
                base_url="https://blackbox.example.com",
            )
            return resp.status_code

        def _webhook_fail(ev_id, payload_obj):
            raw_b = json.dumps(payload_obj).encode("utf-8")
            sig_b = compute_razorpay_webhook_signature(raw_b, TEST_RZP_WEBHOOK_SECRET)
            barrier.wait(timeout=5)
            st_b, _ = self.backend.deliver_webhook(raw_b, sig_b, event_id=ev_id)
            return st_b

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [
                pool.submit(_browser_fail, race_pay_id),
                pool.submit(_browser_fail, race_pay_id),
                pool.submit(_browser_fail, ""),
                pool.submit(
                    _webhook_fail,
                    "evt_race_pf_with_sub",
                    {
                        "event": "payment.failed",
                        "created_at": 1796984300,
                        "payload": {
                            "subscription": {"entity": {"id": biz_sub_race, "status": "created"}},
                            "payment": {"entity": {"id": race_pay_id, "subscription_id": biz_sub_race, "status": "failed", "amount": 99900, "currency": "INR"}},
                        },
                    },
                ),
                pool.submit(
                    _webhook_fail,
                    "evt_race_pf_no_sub",
                    {
                        "event": "payment.failed",
                        "created_at": 1796984301,
                        "payload": {
                            "payment": {
                                "entity": {
                                    "id": race_pay_id,
                                    "status": "failed",
                                    "amount": 99900,
                                    "currency": "INR",
                                    "notes": {"owner_id": self.free_user["id"], "plan_code": "BUSINESS"},
                                }
                            }
                        },
                    },
                ),
                pool.submit(
                    _webhook_fail,
                    "evt_race_sub_pending",
                    {
                        "event": "subscription.pending",
                        "created_at": 1796984302,
                        "payload": {"subscription": {"entity": {"id": biz_sub_race, "status": "pending"}}},
                    },
                ),
            ]
            statuses = [f.result(timeout=15) for f in futs]

        self.assertEqual(statuses, [200] * 6)
        self.assertEqual(_failed_audit_count() - before_race_audits, 1)
        race_failed_txs = [
            t
            for t in self.backend.payment_transactions
            if t.get("provider_subscription_id") == biz_sub_race and t["status"] == "FAILED"
        ]
        race_open_txs = [
            t
            for t in self.backend.payment_transactions
            if t.get("provider_subscription_id") == biz_sub_race and t["status"] in ("CREATED", "PENDING")
        ]
        self.assertEqual(len(race_failed_txs), 1)
        self.assertEqual(race_failed_txs[0]["provider_payment_id"], race_pay_id)
        self.assertEqual(race_open_txs, [])

        # 6. Reverse-order race: standalone webhook WITHOUT subscription_id arrives BEFORE browser callback,
        #    followed by browser callback WITH subscription_id and subscription.pending -> strictly 1 audit entry
        #    and superseded CREATED slot closed to CANCELED!
        biz_sub_rev = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        before_rev_audits = _failed_audit_count()
        rev_pay_id = "pay_bizrev0005"

        raw_rev_hook = json.dumps(
            {
                "event": "payment.failed",
                "created_at": 1796984400,
                "payload": {
                    "payment": {
                        "entity": {
                            "id": rev_pay_id,
                            "status": "failed",
                            "amount": 99900,
                            "currency": "INR",
                            "notes": {"owner_id": self.free_user["id"], "plan_code": "BUSINESS"},
                        }
                    }
                },
            }
        ).encode("utf-8")
        st_rev_w, _ = self.backend.deliver_webhook(
            raw_rev_hook, compute_razorpay_webhook_signature(raw_rev_hook, TEST_RZP_WEBHOOK_SECRET), event_id="evt_rev_nosub_1"
        )
        self.assertEqual(st_rev_w, 200)
        self.assertEqual(
            c.post(
                "/api/cloud/billing/checkout/failure",
                json={"razorpay_subscription_id": biz_sub_rev, "razorpay_payment_id": rev_pay_id, "error_code": "BAD_REQUEST_ERROR"},
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            ).status_code,
            200,
        )
        raw_rev_pend = json.dumps(
            {
                "event": "subscription.pending",
                "created_at": 1796984401,
                "payload": {"subscription": {"entity": {"id": biz_sub_rev, "status": "pending"}}},
            }
        ).encode("utf-8")
        st_rev_p, _ = self.backend.deliver_webhook(
            raw_rev_pend, compute_razorpay_webhook_signature(raw_rev_pend, TEST_RZP_WEBHOOK_SECRET), event_id="evt_rev_pend_2"
        )
        self.assertEqual(st_rev_p, 200)
        self.assertEqual(_failed_audit_count() - before_rev_audits, 1)
        rev_failed = [t for t in self.backend.payment_transactions if t.get("provider_payment_id") == rev_pay_id]
        self.assertEqual(len(rev_failed), 1)
        self.assertEqual(rev_failed[0]["provider_subscription_id"], biz_sub_rev)
        self.assertEqual(
            [t for t in self.backend.payment_transactions if t.get("provider_subscription_id") == biz_sub_rev and t["status"] in ("CREATED", "PENDING")],
            [],
        )

        # Active paid PRO subscription STILL 100% untouched!
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "PRO")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["status"], "ACTIVE")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["external_subscription_id"], pro_sub)

        # 7. Verify incremental 0003 migration holds the idempotency fix, 0001 is restored to its original content,
        #    and future-enhancement documentation is preserved
        with open(os.path.join(ROOT, "supabase", "migrations", "202612120001_phase6b_razorpay_payments_schema.sql"), "r", encoding="utf-8") as fh:
            sql_0001 = fh.read()
        with open(os.path.join(ROOT, "supabase", "migrations", "202612120003_phase6b_payment_failure_idempotency.sql"), "r", encoding="utf-8") as fh:
            sql_0003 = fh.read()
        self.assertNotIn("duplicate_failure_suppressed", sql_0001)
        self.assertIn("duplicate_failure_suppressed", sql_0003)
        self.assertIn("superseded_by_failed_transaction_id", sql_0003)
        with open(os.path.join(ROOT, "docs", "PHASE6B_RAZORPAY_SETUP_AND_TESTING.md"), "r", encoding="utf-8") as fh:
            doc_src = fh.read()
        self.assertIn("Future Enhancements", doc_src)
        self.assertIn("Separate Month / Year Card Expiry Dropdown UI", doc_src)
        self.assertIn("staging_phase6b_migration_0003.sql", doc_src)
        self.assertIn("/cancel", doc_src)

    def test_webhooks_never_activate_on_mandate_handle_out_of_order_and_retry_recovery(self):
        app = self._make_app(rzp_test_enabled=True)
        c_free = app.test_client()
        csrf_free = self._login(c_free, "free6b@example.com", "StrongPass!111")
        sub_id = c_free.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]

        def _send_hook(obj, event_id):
            raw = json.dumps(obj).encode("utf-8")
            sig = compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET)
            return self.backend.deliver_webhook(raw, sig, event_id=event_id)

        # 1. Invalid webhook signature -> 401
        raw_any = json.dumps({"event": "subscription.charged", "payload": {}}).encode("utf-8")
        st_bad, bad_res = self.backend.deliver_webhook(raw_any, "deadbeef" * 8, event_id="evt_bad_001")
        self.assertEqual(st_bad, 401)
        self.assertEqual(bad_res["error_code"], "INVALID_WEBHOOK_SIGNATURE")

        # 2. `subscription.authenticated` AND `subscription.activated` NEVER activate paid access!
        for ev_name, ev_id in (("subscription.authenticated", "evt_mand_001"), ("subscription.activated", "evt_act_002")):
            st_m, res_m = _send_hook(
                {
                    "event": ev_name,
                    "created_at": 1796983400,
                    "payload": {
                        "subscription": {"entity": {"id": sub_id, "status": "authenticated", "notes": {"owner_id": self.free_user["id"], "plan_code": "BUSINESS"}}},
                        "payment": {"entity": {"id": "pay_mandate_only01", "subscription_id": sub_id, "status": "captured", "amount": 99900, "currency": "INR"}},
                    },
                },
                ev_id,
            )
            self.assertEqual(st_m, 200)
            self.assertEqual(res_m["status"], "ignored")
            self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # 3. Transient Razorpay API outage during `subscription.charged` -> returns 503 WITHOUT consuming event_id;
        #    retry after recovery succeeds (200) and activates BUSINESS!
        self.backend.seed_valid_captured_charge(sub_id, "pay_testhook001", "inv_testhook001", created_at=1796983500)
        charge_obj = {
            "event": "subscription.charged",
            "created_at": 1796983500,
            "payload": {
                "subscription": {"entity": {"id": sub_id, "status": "active", "plan_id": TEST_RZP_PLAN_IDS["BUSINESS"], "notes": {"owner_id": self.free_user["id"], "plan_code": "BUSINESS"}}},
                "payment": {"entity": {"id": "pay_testhook001", "subscription_id": sub_id, "invoice_id": "inv_testhook001", "status": "captured", "amount": 99900, "currency": "INR"}},
            },
        }
        self.backend.mock_razorpay_api_outage = True
        st_out, out_res = _send_hook(charge_obj, "evt_charge_retry_001")
        self.assertEqual(st_out, 503)
        self.assertTrue(out_res["retryable"])
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        self.backend.mock_razorpay_api_outage = False
        st_rec, rec_res = _send_hook(charge_obj, "evt_charge_retry_001")
        self.assertEqual(st_rec, 200)
        self.assertFalse(rec_res["duplicate"])
        self.assertEqual(rec_res["status"], "processed")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "BUSINESS")
        audit_count_after_first = len(self.backend.subscription_audit_logs)

        # 4. Exact duplicate webhook delivery -> duplicate_ignored, ZERO duplicate audit/tx rows!
        st_dup, dup_res = _send_hook(charge_obj, "evt_charge_retry_001")
        self.assertEqual(st_dup, 200)
        self.assertTrue(dup_res["duplicate"])
        self.assertEqual(dup_res["status"], "duplicate_ignored")
        self.assertEqual(len(self.backend.subscription_audit_logs), audit_count_after_first)

        # 5. Out-of-order delayed `payment.failed` AND `subscription.cancelled` older than `last_billing_event_at`
        #    MUST be ignored without demoting the newer ACTIVE BUSINESS subscription or overwriting CAPTURED payment!
        st_old_fail, old_fail_res = _send_hook(
            {
                "event": "payment.failed",
                "created_at": 1796983450,  # OLDER than 1796983500!
                "payload": {
                    "subscription": {"entity": {"id": sub_id, "status": "halted"}},
                    "payment": {"entity": {"id": "pay_testhook001", "subscription_id": sub_id, "status": "failed", "amount": 99900, "currency": "INR"}},
                },
            },
            "evt_stale_fail_001",
        )
        self.assertEqual(st_old_fail, 200)
        self.assertEqual(old_fail_res["status"], "ignored")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["status"], "ACTIVE")
        cap_tx = next(t for t in self.backend.payment_transactions if t.get("provider_payment_id") == "pay_testhook001")
        self.assertEqual(cap_tx["status"], "CAPTURED")

        st_old_can, old_can_res = _send_hook(
            {
                "event": "subscription.cancelled",
                "created_at": 1796983460,  # OLDER than 1796983500!
                "payload": {"subscription": {"entity": {"id": sub_id, "status": "cancelled"}}},
            },
            "evt_stale_can_001",
        )
        self.assertEqual(st_old_can, 200)
        self.assertEqual(old_can_res["status"], "ignored")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["status"], "ACTIVE")

        # 6. Newer `subscription.halted` -> transitions non-destructively to PAST_DUE (zero devices deleted!)
        self.backend.devices["dev-persist-1"] = {"id": "dev-persist-1", "owner_id": self.free_user["id"], "status": "ACTIVE", "label": "Node-1"}
        st_halt, _ = _send_hook(
            {
                "event": "subscription.halted",
                "created_at": 1796983600,
                "payload": {
                    "subscription": {"entity": {"id": sub_id, "status": "halted"}},
                    "payment": {"entity": {"id": "pay_testhalt002", "subscription_id": sub_id, "status": "failed", "amount": 99900, "currency": "INR", "error_code": "PAYMENT_FAILED"}},
                },
            },
            "evt_halt_newer_002",
        )
        self.assertEqual(st_halt, 200)
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["status"], "PAST_DUE")
        self.assertIn("dev-persist-1", self.backend.devices)

        # 7. Beta user who upgrades to BUSINESS and later cancels -> complimentary BETA_GRANDFATHERED PRO restored!
        c_beta = app.test_client()
        csrf_beta = self._login(c_beta, "beta6b@example.com", "StrongPass!222")
        b_sub = c_beta.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        self.backend.seed_valid_captured_charge(b_sub, "pay_betabiz001", "inv_betabiz001", created_at=1796983700)
        _send_hook(
            {
                "event": "subscription.charged",
                "created_at": 1796983700,
                "payload": {
                    "subscription": {"entity": {"id": b_sub, "status": "active", "plan_id": TEST_RZP_PLAN_IDS["BUSINESS"]}},
                    "payment": {"entity": {"id": "pay_betabiz001", "subscription_id": b_sub, "invoice_id": "inv_betabiz001", "status": "captured", "amount": 99900, "currency": "INR"}},
                },
            },
            "evt_beta_act_001",
        )
        self.assertEqual(self.backend.user_subscriptions[self.beta_user["id"]]["plan_code"], "BUSINESS")
        self.assertTrue(self.backend.user_subscriptions[self.beta_user["id"]]["beta_grandfathered"])

        _send_hook(
            {
                "event": "subscription.cancelled",
                "created_at": 1796983800,
                "payload": {"subscription": {"entity": {"id": b_sub, "status": "cancelled"}}},
            },
            "evt_beta_can_002",
        )
        restored_beta = self.backend.user_subscriptions[self.beta_user["id"]]
        self.assertEqual(restored_beta["plan_code"], "PRO")
        self.assertEqual(restored_beta["status"], "BETA_GRANDFATHERED")

    def test_cross_account_payment_history_isolation_and_no_secret_exposure(self):
        app = self._make_app(rzp_test_enabled=True)
        c_free = app.test_client()
        c_other = app.test_client()
        csrf_free = self._login(c_free, "free6b@example.com", "StrongPass!111")
        csrf_other = self._login(c_other, "other6b@example.com", "StrongPass!333")

        sub_id = c_free.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]

        # Other user cannot verify Free user's checkout subscription_id (404)
        hijack_sig = compute_razorpay_subscription_signature("pay_hijack111111", sub_id, TEST_RZP_KEY_SECRET)
        r_hijack = c_other.post(
            "/api/cloud/billing/checkout/verify",
            json={"razorpay_payment_id": "pay_hijack111111", "razorpay_subscription_id": sub_id, "razorpay_signature": hijack_sig},
            headers={"X-CSRF-Token": csrf_other},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_hijack.status_code, 404)

        # Other user sees 0 of Free user's payment transactions
        other_bill = c_other.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(other_bill["payment_transactions"], [])

        # Direct PostgREST write to payment_transactions or read of billing_webhook_events / billing_runtime_config -> 403
        tok_other, _ = self.backend._issue_tokens(self.other_user["id"])
        for method, path in (
            ("POST", "/rest/v1/payment_transactions"),
            ("GET", "/rest/v1/billing_webhook_events"),
            ("GET", "/rest/v1/billing_runtime_config"),
        ):
            st, _, _ = self.backend.transport(
                method,
                f"https://mockproj.supabase.co{path}",
                {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {tok_other}"},
                json.dumps({"owner_id": self.other_user["id"]}).encode("utf-8") if method == "POST" else None,
                5.0,
            )
            self.assertEqual(st, 403)

        # Confirm Windows agent ZIP never bundles cloud/payments.py or Razorpay secrets
        _, _, bundled_names = build_windows_agent_bundle()
        self.assertNotIn("agent_src/cloud/payments.py", bundled_names)

        # Confirm UI formatter outputs clean INR amount & strips unexpected fields
        fmt = format_payment_transaction_for_ui({"amount_minor": 29900, "plan_code": "PRO", "status": "CAPTURED", "provider_invoice_id": "inv_ui123456", "secret": "never"})
        self.assertEqual(fmt["amount_display"], "₹299")
        self.assertEqual(fmt["provider_invoice_id"], "inv_ui123456")
        self.assertNotIn("secret", fmt)

    def test_phase6b_sql_migrations_rls_grants_and_edge_function_audit(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        def _strip_comments(sql):
            return "\n".join(ln for ln in sql.splitlines() if not ln.strip().startswith("--"))

        schema_sql = _strip_comments(_read("supabase", "migrations", "202612120001_phase6b_razorpay_payments_schema.sql"))
        rls_raw = _read("supabase", "migrations", "202612120002_phase6b_razorpay_rls_and_grants.sql")
        rls_sql = _strip_comments(rls_raw)

        # 1. All 3 Phase 6B tables created, RLS + FORCE RLS enabled, targeted revocations
        for tbl in ("public.billing_runtime_config", "public.payment_transactions", "public.billing_webhook_events"):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", schema_sql)
            self.assertRegex(rls_sql, rf"ALTER TABLE {re.escape(tbl)}\s+ENABLE ROW LEVEL SECURITY;")
            self.assertRegex(rls_sql, rf"ALTER TABLE {re.escape(tbl)}\s+FORCE ROW LEVEL SECURITY;")
            self.assertRegex(rls_sql, rf"REVOKE ALL ON TABLE {re.escape(tbl)}\s+FROM PUBLIC, anon, authenticated, service_role;")

        # 2. Fail-closed production guard & hardened constraints in SQL
        self.assertIn("VALUES (TRUE, 'production', FALSE)", schema_sql)
        self.assertIn("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION", schema_sql)
        self.assertIn("EXACT_AMOUNT_MISMATCH", schema_sql)
        self.assertIn("PAYMENT_REPLAY_DETECTED", schema_sql)
        self.assertIn("INVOICE_REPLAY_DETECTED", schema_sql)
        self.assertIn("CHECKOUT_ALREADY_IN_PROGRESS", schema_sql)
        self.assertIn("PLAN_ALREADY_ACTIVE", schema_sql)
        self.assertIn("BETA_ALREADY_HAS_COMPLIMENTARY_PRO", schema_sql)
        self.assertIn("uq_payment_transactions_active_checkout", schema_sql)
        self.assertIn("uq_payment_transactions_provider_payment_id", schema_sql)
        self.assertIn("uq_payment_transactions_provider_invoice_id", schema_sql)
        self.assertIn("CHECK (is_test_mode = TRUE)", schema_sql)
        self.assertNotIn("timezone('utc', now())", schema_sql.lower())
        self.assertNotIn("CONCURRENTLY", schema_sql.upper())
        self.assertNotIn("CREATE EXTENSION", schema_sql.upper())
        self.assertEqual(schema_sql.count("$$") % 2, 0)

        # 3. Zero pg_catalog prefix on SQL grammar keywords; all 5 RPCs have empty search_path + #variable_conflict use_column + zero RECORD vars
        for kw in ("greatest", "least", "coalesce", "nullif"):
            self.assertNotIn(f"pg_catalog.{kw}(", schema_sql.lower())
        self.assertNotRegex(schema_sql, r"\bRECORD\b")
        expected_rpcs = (
            "reserve_razorpay_checkout_slot",
            "finalize_razorpay_checkout_slot",
            "verify_and_activate_razorpay_payment",
            "record_razorpay_payment_failure",
            "process_razorpay_webhook_event",
        )
        for fn in expected_rpcs:
            self.assertIn(f"CREATE OR REPLACE FUNCTION public.{fn}(", schema_sql)
            self.assertIn(f"REVOKE ALL ON FUNCTION public.{fn}(", rls_sql)
            self.assertIn(f"GRANT EXECUTE ON FUNCTION public.{fn}(", rls_sql)
        fn_count = len(re.findall(r"CREATE OR REPLACE FUNCTION\s+public\.", schema_sql))
        self.assertEqual(fn_count, 5)
        self.assertEqual(len(re.findall(r"SET\s+search_path\s*=\s*''", schema_sql)), fn_count)
        self.assertEqual(len(re.findall(r"#variable_conflict use_column", schema_sql)), fn_count)

        # 4. Zero anon grants, zero authenticated writes, zero billing_webhook_events / billing_runtime_config for authenticated,
        #    and `billing_runtime_config` is READ-ONLY even for service_role!
        self.assertNotIn("TO anon;", rls_sql)
        self.assertNotIn("ALL TABLES IN SCHEMA", rls_sql.upper())
        self.assertNotIn("ALL FUNCTIONS IN SCHEMA", rls_sql.upper())
        self.assertIn("GRANT SELECT ON TABLE public.billing_runtime_config TO service_role;", rls_sql)
        self.assertNotRegex(rls_sql, r"GRANT\s+[^;]*(INSERT|UPDATE|DELETE)[^;]*billing_runtime_config")
        auth_sec = _strip_comments(rls_raw.split("-- 4. MINIMUM READ-ONLY GRANTS")[1].split("-- 5. MULTI-TENANT RLS")[0])
        for wkw in ("INSERT", "UPDATE", "DELETE"):
            self.assertNotIn(wkw, auth_sec)
        self.assertNotIn("billing_webhook_events", auth_sec)
        self.assertNotIn("billing_runtime_config", auth_sec)

        # 5. Incremental migration 202612120003 is strictly minimal (ONLY the 2 replaced functions + service_role-only grants,
        #    ZERO table/RLS/config/data alterations, exact signature parity & PostgreSQL runtime safety)
        inc_raw = _read("supabase", "migrations", "202612120003_phase6b_payment_failure_idempotency.sql")
        inc_sql = _strip_comments(inc_raw)
        inc_fns = re.findall(r"CREATE OR REPLACE FUNCTION\s+public\.([a-z0-9_]+)\(", inc_sql)
        self.assertEqual(inc_fns, ["record_razorpay_payment_failure", "process_razorpay_webhook_event"])
        self.assertEqual(len(re.findall(r"SET\s+search_path\s*=\s*''", inc_sql)), 2)
        self.assertEqual(len(re.findall(r"#variable_conflict use_column", inc_sql)), 2)
        self.assertEqual(inc_sql.count("$$") % 2, 0)
        self.assertNotRegex(inc_sql, r"\bRECORD\b")
        for kw in ("greatest", "least", "coalesce", "nullif"):
            self.assertNotIn(f"pg_catalog.{kw}(", inc_sql.lower())
        for forbidden_ddl in (
            "CREATE TABLE",
            "DROP TABLE",
            "ALTER TABLE",
            "CREATE POLICY",
            "DROP POLICY",
            "DELETE FROM",
            "TRUNCATE",
            "CREATE INDEX",
            "DROP INDEX",
            "UPDATE PUBLIC.BILLING_RUNTIME_CONFIG",
            "TO ANON;",
            "TO AUTHENTICATED;",
        ):
            self.assertNotIn(forbidden_ddl, inc_sql.upper())
        for fn in ("record_razorpay_payment_failure", "process_razorpay_webhook_event"):
            self.assertIn(f"REVOKE ALL ON FUNCTION public.{fn}(", inc_sql)
            self.assertIn(f"GRANT EXECUTE ON FUNCTION public.{fn}(", inc_sql)
        self.assertIn("pg_advisory_xact_lock", inc_sql)
        self.assertIn("duplicate_failure_suppressed", inc_sql)
        self.assertNotIn("duplicate_failure_suppressed", schema_sql)

        # 6. Edge Functions enforce production guard, captured-only + paid-invoice + exact amount, never mandate-only activation
        rzp_shared = _read("supabase", "functions", "_shared", "razorpay.ts")
        chk_ts = _read("supabase", "functions", "billing-checkout", "index.ts")
        hook_ts = _read("supabase", "functions", "razorpay-webhook", "index.ts")
        cfg_toml = _read("supabase", "config.toml")

        self.assertIn("assertNonProductionTestBillingEnv", rzp_shared)
        self.assertIn("TEST_PAYMENTS_BLOCKED_IN_PRODUCTION", rzp_shared)
        self.assertIn("verifyCapturedSubscriptionChargeWithRazorpay", rzp_shared)
        self.assertIn('payStatus !== "captured"', rzp_shared)
        self.assertIn('subStatus !== "active"', rzp_shared)
        self.assertIn('invStatus !== "paid"', rzp_shared)
        self.assertIn("payAmount !== expectedAmountMinor", rzp_shared)
        self.assertIn("rzp_live_", rzp_shared)
        self.assertIn("reserve_razorpay_checkout_slot", chk_ts)
        self.assertIn("finalize_razorpay_checkout_slot", chk_ts)
        self.assertIn("verifyCapturedSubscriptionChargeWithRazorpay", chk_ts)
        self.assertIn("verifyCapturedSubscriptionChargeWithRazorpay", hook_ts)
        self.assertIn("NEVER_ACTIVATE_MANDATE_EVENTS", hook_ts)
        self.assertIn("await req.text()", hook_ts)
        self.assertIn("[functions.billing-checkout]", cfg_toml)
        self.assertIn("[functions.razorpay-webhook]", cfg_toml)

        # 6. Staging live test file remains strictly locked to staging project dxmzehfxadzetlhwidoc
        stg_py = _read("tests", "test_phase6b_live_staging_optional.py")
        self.assertIn('EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"', stg_py)
        self.assertNotIn("load_dotenv=True", stg_py)

    def test_all_five_edge_functions_use_modern_opaque_keys_and_no_direct_legacy_env_coupling(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        # 1. All 5 Edge Functions MUST use `_shared/supabase.ts` and contain ZERO direct legacy key reads
        all_five = (
            "ingest-telemetry",
            "pair-device",
            "device-manage",
            "billing-checkout",
            "razorpay-webhook",
        )
        for fn in all_five:
            src = _read("supabase", "functions", fn, "index.ts")
            self.assertIn("../_shared/supabase.ts", src, f"{fn} must import _shared/supabase.ts")
            self.assertIn("initAdminContext", src, f"{fn} must initialize admin client via initAdminContext()")
            self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", src, f"{fn} must not directly depend on legacy SUPABASE_SERVICE_ROLE_KEY")
            self.assertNotIn("SUPABASE_ANON_KEY", src, f"{fn} must not directly depend on legacy SUPABASE_ANON_KEY")

        # 2. User-authenticated Edge Functions strictly verify ECC P-256 / legacy JWTs via verifyAuthenticatedUserJwt
        for fn in ("device-manage", "billing-checkout"):
            src = _read("supabase", "functions", fn, "index.ts")
            self.assertIn("verifyAuthenticatedUserJwt", src)

        # 3. `razorpay-webhook` verifies X-Razorpay-Signature BEFORE checking RAZORPAY_KEY_ID format
        hook_src = _read("supabase", "functions", "razorpay-webhook", "index.ts")
        self.assertLess(
            hook_src.index("verifyRazorpayWebhookSignature("),
            hook_src.index("assertRazorpayTestModeKey("),
            "razorpay-webhook must authenticate X-Razorpay-Signature BEFORE checking RAZORPAY_KEY_ID",
        )

        # 4. Shared key resolver supports named `phase6b_staging` inside `SUPABASE_SECRET_KEYS`,
        #    strips `Authorization: Bearer sb_*` for opaque keys, and preserves legacy production fallback
        keys_ts = _read("supabase", "functions", "_shared", "supabase_keys.ts")
        self.assertIn("SUPABASE_SECRET_KEYS", keys_ts)
        self.assertIn('"phase6b_staging"', keys_ts)
        self.assertIn("SUPABASE_PUBLISHABLE_KEYS", keys_ts)
        self.assertIn("SUPABASE_SERVICE_ROLE_KEY", keys_ts)
        self.assertIn('headers.set("apikey", clean)', keys_ts)
        self.assertIn('headers.delete("Authorization")', keys_ts)

        # 5. Python client rejects opaque sb_publishable_ / sb_secret_ keys inside Authorization: Bearer
        self.assertTrue(is_opaque_supabase_key("sb_publishable_mock123456"))
        self.assertTrue(is_opaque_supabase_key("sb_secret_mock123456"))
        self.assertFalse(is_opaque_supabase_key("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxIn0.sig"))
        cli = SupabaseClient(
            CloudConfig(
                supabase_url="https://mockproj.supabase.co",
                supabase_publishable_key="sb_publishable_mockkey12345",
            )
        )
        with self.assertRaises(ValueError):
            cli._auth_headers("sb_secret_never_as_bearer")
        with self.assertRaises(ValueError):
            cli._auth_headers("sb_publishable_never_as_bearer")
        hdrs = cli._auth_headers("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.valid_es256")
        self.assertTrue(hdrs["Authorization"].startswith("Bearer eyJ"))

        # 6. Python Razorpay key validator accepts official test keys (including quote/BOM normalization)
        #    and strictly blocks live keys (case-insensitive) and swapped secrets/placeholders
        self.assertEqual(validate_razorpay_test_key_id(' "rzp_test_1DP5mmOlF5G5ag" '), "rzp_test_1DP5mmOlF5G5ag")
        self.assertEqual(validate_razorpay_test_key_id("\ufeff'rzp_test_S123456789abcd'"), "rzp_test_S123456789abcd")
        for bad_key in (
            "rzp_live_ABC1234567890",
            "RZP_LIVE_ABC1234567890",
            '"rzp_live_ABC1234567890"',
            "rzp_test_REPLACE_ME",
            "AbCdEfGhIjKlMnOpQrStUvWx",
        ):
            with self.assertRaises(ValueError):
                validate_razorpay_test_key_id(bad_key)

        # 7. Native Node 24 TypeScript syntax check + runtime unit tests for Edge Function helpers
        node_bin = shutil.which("node")
        if node_bin:
            ts_files = [
                os.path.join(ROOT, "supabase", "functions", "_shared", "supabase_keys.ts"),
                os.path.join(ROOT, "supabase", "functions", "_shared", "supabase.ts"),
                os.path.join(ROOT, "supabase", "functions", "_shared", "razorpay.ts"),
                os.path.join(ROOT, "supabase", "functions", "_shared", "security.ts"),
                os.path.join(ROOT, "supabase", "functions", "ingest-telemetry", "index.ts"),
                os.path.join(ROOT, "supabase", "functions", "pair-device", "index.ts"),
                os.path.join(ROOT, "supabase", "functions", "device-manage", "index.ts"),
                os.path.join(ROOT, "supabase", "functions", "billing-checkout", "index.ts"),
                os.path.join(ROOT, "supabase", "functions", "razorpay-webhook", "index.ts"),
            ]
            for ts_path in ts_files:
                chk = subprocess.run([node_bin, "--check", ts_path], capture_output=True, text=True, timeout=15)
                self.assertEqual(chk.returncode, 0, f"TypeScript syntax check failed for {ts_path}: {chk.stderr}")

            ts_test = os.path.join(ROOT, "tests", "test_edge_keys_and_razorpay.test.ts")
            run_ts = subprocess.run([node_bin, "--test", ts_test], capture_output=True, text=True, timeout=30)
            self.assertEqual(run_ts.returncode, 0, f"TypeScript unit tests failed:\n{run_ts.stdout}\n{run_ts.stderr}")

        # 8. Verify staging Test 04 well-formed untrusted HS256 JWT builder & GoTrue 401/403 bad_jwt validator
        from tests.test_phase6b_live_staging_optional import (
            _decode_jwt_header,
            build_well_formed_untrusted_hs256_jwt,
            is_valid_auth_user_rejection,
        )

        tok = build_well_formed_untrusted_hs256_jwt(
            "https://dxmzehfxadzetlhwidoc.supabase.co",
            "00000000-0000-0000-0000-000000000001",
        )
        parts = tok.split(".")
        self.assertEqual(len(parts), 3)
        self.assertEqual(_decode_jwt_header(tok), {"alg": "HS256", "typ": "JWT"})
        # Signature must be valid 32-byte base64url HMAC-SHA256 (43 unpadded chars)
        self.assertEqual(len(parts[2]), 43)
        self.assertRegex(parts[2], r"^[A-Za-z0-9_-]{43}$")

        # Accepts GoTrue 403 bad_jwt and 401 auth rejections; NEVER accepts 200 or a user payload!
        self.assertTrue(
            is_valid_auth_user_rejection(403, {"code": 403, "error_code": "bad_jwt", "msg": "invalid JWT"})
        )
        self.assertTrue(
            is_valid_auth_user_rejection(401, {"code": 401, "error_code": "invalid_jwt", "msg": "Invalid JWT"})
        )
        self.assertFalse(is_valid_auth_user_rejection(200, {"id": "user-123", "email": "x@example.com"}))
        self.assertFalse(is_valid_auth_user_rejection(403, {"id": "user-123", "error_code": "bad_jwt"}))
        self.assertFalse(is_valid_auth_user_rejection(403, {"msg": "unrelated forbidden response"}))
        self.assertFalse(is_valid_auth_user_rejection(500, {"error_code": "bad_jwt"}))


if __name__ == "__main__":
    unittest.main()
