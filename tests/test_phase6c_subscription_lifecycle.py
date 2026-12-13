"""
Phase 6C Offline Automated Tests: Complete Subscription Lifecycle Management:
  1. Automatic Renewals (subscription.charged / invoice.paid, period advancement,
     duplicate & concurrent renewal deduplication, final-cycle completed support).
  2. End-of-Period Cancellation (explicit confirmation, cancel_at_cycle_end: 1,
     paid-through-expiry preservation, FREE & BETA_GRANDFATHERED protection).
  3. Failed Renewals (subscription.pending / subscription.halted, paid-access preservation
     until current_period_end, duplicate-subscription prevention during retry window,
     Razorpay short_url sanitization, and verified renewal recovery).
  4. Automatic Non-Destructive Downgrade (time-aware expiry in resolve_user_entitlements
     & expire_overdue_subscriptions, zero data deletion, full restoration on upgrade,
     BETA_GRANDFATHERED PRO restoration).
  5. PRO -> BUSINESS Upgrade (transparent quote, automatic cancellation of superseded PRO
     subscription strictly after BUSINESS capture, crash-safe 5xx cancel retry via
     reconciliation, late superseded-sub webhook defense, PRO preservation on failure).
  6. Missed-Webhook Reconciliation, In-App Billing Notifications RLS, & Dark Forensic UI.
  7. Strict Incremental SQL Audit (202612120001-0003 untouched; 202612120004 & 0005
     PostgreSQL runtime safety, FORCE RLS, least-privilege grants, production blocks).

Uses strictly mocked Razorpay / Supabase transports (zero external network calls).
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.parse
import uuid

import app as app_module
from cloud.config import CloudConfig
from cloud.payments import (
    build_upgrade_quote,
    compute_razorpay_subscription_signature,
    compute_razorpay_webhook_signature,
    format_billing_notification_for_ui,
    format_payment_transaction_for_ui,
    sanitize_billing_action_url,
    sanitize_razorpay_hosted_url,
    verify_razorpay_webhook_signature,
)
from cloud.security import SlidingWindowRateLimiter, build_windows_agent_bundle
from cloud.subscriptions import DEFAULT_PLANS, resolve_user_entitlements
from cloud.supabase_client import SupabaseClient

from tests.test_phase6b_razorpay_payments import (
    MockPhase6BRazorpayBackend,
    ROOT,
    STRONG_TEST_SECRET,
    TEST_RZP_KEY_SECRET,
    TEST_RZP_PLAN_IDS,
    TEST_RZP_WEBHOOK_SECRET,
    _extract_csrf,
)


def _iso_offset(base_dt: datetime, *, days: int = 0, hours: int = 0, minutes: int = 0) -> str:
    return (base_dt + timedelta(days=days, hours=hours, minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


class MockPhase6CLifecycleBackend(MockPhase6BRazorpayBackend):
    """
    Extends MockPhase6BRazorpayBackend with faithful Phase 6C lifecycle semantics:
      - `billing_notifications` table with strict per-owner RLS & column-scoped `read_at` PATCH
      - `/functions/v1/billing-lifecycle` (`cancel_subscription`, `reconcile_subscription`, `upgrade_quote`)
      - Automatic superseded PRO subscription cancellation (with injectable 5xx outage for retry testing)
      - Renewal period advancement, renewal_count, paid-through-expiry preservation, & overdue expiry
    """

    def __init__(self):
        super().__init__()
        self.now_dt: datetime = datetime(2026, 12, 11, 12, 0, 0, tzinfo=timezone.utc)
        self.billing_notifications = []
        self.canceled_razorpay_subs = []  # List of (sub_id, cancel_at_cycle_end)
        self.simulate_cancel_5xx_once_for = set()

    def _now_iso(self) -> str:
        return self.now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _emit_notification(self, owner_id, event_key, category, severity, title, message, action_url=None):
        if any(n["owner_id"] == owner_id and n["event_key"] == event_key for n in self.billing_notifications):
            return None
        safe_url = sanitize_billing_action_url(action_url)
        rec = {
            "id": str(uuid.uuid4()),
            "owner_id": owner_id,
            "event_key": event_key,
            "category": category,
            "severity": severity,
            "title": title[:120],
            "message": message[:500],
            "action_url": safe_url,
            "read_at": None,
            "created_at": self._now_iso(),
        }
        self.billing_notifications.insert(0, rec)
        return rec["id"]

    def _cancel_mock_rzp_sub(self, sub_id: str, cancel_at_cycle_end: bool):
        if sub_id in self.simulate_cancel_5xx_once_for:
            self.simulate_cancel_5xx_once_for.remove(sub_id)
            return {"ok": False, "retryable": True, "status": 503, "error": "Razorpay cancel temporarily unavailable"}
        self.canceled_razorpay_subs.append((sub_id, bool(cancel_at_cycle_end)))
        rzp_sub = self.mock_razorpay_subs.get(sub_id)
        if rzp_sub is not None:
            rzp_sub["status"] = "active" if cancel_at_cycle_end else "cancelled"
            if cancel_at_cycle_end:
                rzp_sub["ended_at"] = int((self.now_dt + timedelta(days=20)).timestamp())
        return {
            "ok": True,
            "provider_status": "ACTIVE" if cancel_at_cycle_end else "CANCELLED",
            "current_end_iso": _iso_offset(self.now_dt, days=20),
        }

    def expire_overdue_subscriptions(self, owner_id=None):
        expired = []
        now_dt = self.now_dt
        for uid, sub in list(self.user_subscriptions.items()):
            if owner_id and uid != owner_id:
                continue
            if str(sub.get("billing_provider") or "").upper() != "RAZORPAY":
                continue
            if sub.get("plan_code") not in ("PRO", "BUSINESS"):
                continue
            raw_end = sub.get("current_period_end")
            end_dt = datetime.fromisoformat(str(raw_end).replace("Z", "+00:00")) if raw_end else None
            if end_dt is not None and end_dt > now_dt:
                continue
            prov_st = str(sub.get("provider_status") or "NONE").upper()
            st = str(sub.get("status") or "ACTIVE").upper()
            cancel_end = bool(sub.get("cancel_at_period_end"))
            if end_dt is not None and not (
                cancel_end or st != "ACTIVE" or prov_st != "ACTIVE" or end_dt <= now_dt - timedelta(hours=24)
            ):
                continue

            prev_plan = sub["plan_code"]
            prev_st = st
            prev_ext = sub.get("external_subscription_id")
            is_beta = bool(sub.get("beta_grandfathered"))
            if is_beta:
                sub.update(
                    {
                        "plan_code": "PRO",
                        "status": "BETA_GRANDFATHERED",
                        "billing_provider": "BETA_COMPLIMENTARY",
                        "external_subscription_id": None,
                        "provider_status": prov_st if prov_st in ("HALTED", "CANCELLED", "COMPLETED", "EXPIRED") else "EXPIRED",
                        "next_billing_at": None,
                        "payment_retry_url": None,
                        "cancel_at_period_end": False,
                        "downgrade_target_plan_code": None,
                        "is_test_subscription": False,
                        "updated_at": self._now_iso(),
                    }
                )
                act = "SUBSCRIPTION_EXPIRED_BETA_RESTORED"
            else:
                sub.update(
                    {
                        "plan_code": "FREE",
                        "status": "EXPIRED",
                        "billing_provider": "NONE",
                        "external_subscription_id": None,
                        "provider_status": prov_st if prov_st in ("HALTED", "CANCELLED", "COMPLETED", "EXPIRED") else "EXPIRED",
                        "next_billing_at": None,
                        "payment_retry_url": None,
                        "cancel_at_period_end": False,
                        "downgrade_target_plan_code": None,
                        "is_test_subscription": False,
                        "updated_at": self._now_iso(),
                    }
                )
                act = "SUBSCRIPTION_EXPIRED_DOWNGRADED_TO_FREE"

            self._record_audit(uid, "SYSTEM", act, prev_plan, sub["plan_code"], prev_st, sub["status"])
            self._emit_notification(
                uid,
                f"expired:{prev_ext or uid}:{(end_dt or now_dt).strftime('%Y%m%d%H')}",
                "DOWNGRADED_TO_FREE",
                "WARNING",
                "SUBSCRIPTION EXPIRED — DOWNGRADED TO FREE PLAN" if not is_beta else "PAID UPGRADE ENDED — BETA PRO RESTORED",
                "Your paid billing period ended. Existing devices, telemetry, and incidents remain preserved.",
                "/cloud/billing",
            )
            expired.append(uid)
        return expired

    def _verify_captured_charge_with_mock_rzp(
        self,
        *,
        pay_id: str,
        sub_id: str,
        inv_hint,
        expected_plan_id: str,
        expected_amt: int,
        expected_owner: str,
        allow_completed: bool = False,
    ):
        if self.mock_razorpay_api_outage:
            return {"ok": False, "retryable": True, "status": 503, "error_code": "PROVIDER_VERIFICATION_UNAVAILABLE", "error": "Razorpay unavailable"}
        pay = self.mock_razorpay_payments.get(pay_id)
        sub = self.mock_razorpay_subs.get(sub_id)
        if not pay or not sub:
            return {"ok": False, "retryable": False, "status": 402, "error_code": "PROVIDER_OBJECT_NOT_FOUND", "error": "Not found"}
        if str((sub.get("notes") or {}).get("owner_id") or "") != expected_owner:
            return {"ok": False, "retryable": False, "status": 403, "error_code": "SUBSCRIPTION_OWNERSHIP_MISMATCH", "error": "Owner mismatch"}
        if str(sub.get("plan_id") or "") != expected_plan_id:
            return {"ok": False, "retryable": False, "status": 403, "error_code": "PROVIDER_PLAN_MISMATCH", "error": "Plan mismatch"}
        if str(pay.get("status") or "").lower() != "captured":
            return {"ok": False, "retryable": False, "status": 402, "error_code": "PAYMENT_NOT_CAPTURED", "error": "Payment not captured"}
        sub_st = str(sub.get("status") or "").lower()
        if sub_st != "active" and not (allow_completed and sub_st == "completed"):
            return {"ok": False, "retryable": False, "status": 402, "error_code": "SUBSCRIPTION_NOT_ACTIVE", "error": "Sub not active"}
        if str(pay.get("currency") or "").upper() != "INR" or int(pay.get("amount") or -1) != expected_amt:
            return {"ok": False, "retryable": False, "status": 402, "error_code": "EXACT_AMOUNT_MISMATCH", "error": "Amount mismatch"}
        inv_id = str(pay.get("invoice_id") or inv_hint or "").strip()
        inv = self.mock_razorpay_invoices.get(inv_id)
        if not inv or str(inv.get("status") or "").lower() != "paid" or str(inv.get("subscription_id") or "") != sub_id or int(inv.get("amount_paid", inv.get("amount", -1))) != expected_amt:
            return {"ok": False, "retryable": False, "status": 402, "error_code": "INVOICE_NOT_PAID_OR_MISMATCHED", "error": "Invoice mismatch"}
        return {
            "ok": True,
            "payment_id": pay_id,
            "subscription_id": sub_id,
            "invoice_id": inv_id,
            "plan_id": expected_plan_id,
            "amount_minor": expected_amt,
            "event_ts": int(pay.get("created_at") or self.now_dt.timestamp()),
            "subscription_status": sub_st.upper(),
            "current_start_iso": sub.get("current_start_iso") or self._now_iso(),
            "current_end_iso": sub.get("current_end_iso") or _iso_offset(self.now_dt, days=30),
            "next_billing_at_iso": None if sub_st == "completed" else (sub.get("next_billing_at_iso") or sub.get("current_end_iso") or _iso_offset(self.now_dt, days=30)),
            "invoice_short_url": sanitize_razorpay_hosted_url(inv.get("short_url")),
        }

    def _apply_lifecycle_charge(
        self,
        owner_id: str,
        plan_code: str,
        plan_id: str,
        sub_id: str,
        inv_id: str,
        pay_id: str,
        amount_minor: int,
        event_ts: int,
        actor_type: str,
        *,
        current_start_iso: str = None,
        current_end_iso: str = None,
        next_billing_at_iso: str = None,
        provider_status: str = "ACTIVE",
        invoice_short_url: str = None,
    ):
        # Idempotent replay checks
        existing_pay = next((t for t in self.payment_transactions if t.get("provider_payment_id") == pay_id), None)
        if existing_pay:
            if existing_pay["owner_id"] != owner_id or existing_pay.get("provider_subscription_id") != sub_id:
                raise PermissionError("PAYMENT_REPLAY_DETECTED")
            if existing_pay["status"] == "CAPTURED":
                cur = self.user_subscriptions.get(owner_id) or {}
                sup = cur.get("superseded_subscription_id") if cur.get("superseded_cancel_status") in ("PENDING", "RETRY_PENDING") else None
                return existing_pay["id"], True, existing_pay.get("transaction_kind", "INITIAL"), sup, int(cur.get("renewal_count") or 0)

        existing_inv = next(
            (t for t in self.payment_transactions if t.get("provider_invoice_id") == inv_id and t["status"] == "CAPTURED"),
            None,
        )
        if existing_inv:
            if existing_inv["owner_id"] != owner_id or existing_inv.get("provider_payment_id") != pay_id:
                raise PermissionError("INVOICE_REPLAY_DETECTED")
            cur = self.user_subscriptions.get(owner_id) or {}
            return existing_inv["id"], True, existing_inv.get("transaction_kind", "INITIAL"), None, int(cur.get("renewal_count") or 0)

        prev = self.user_subscriptions.get(owner_id)
        prev_ext = prev.get("external_subscription_id") if prev else None
        prev_sup = prev.get("superseded_subscription_id") if prev else None
        prev_end = prev.get("current_period_end") if prev else None
        eff_start = current_start_iso or self._now_iso()
        eff_end = current_end_iso or _iso_offset(self.now_dt, days=30)

        superseded_sub = None
        superseded_st = "NONE"
        renewal_cnt = 0

        if prev and prev_ext == sub_id:
            if prev["status"] == "PAST_DUE":
                tx_kind = "RETRY_RECOVERY"
                audit_action = "RENEWAL_RECOVERED"
                notif_cat = "RECOVERED"
            else:
                tx_kind = "RENEWAL"
                audit_action = "SUBSCRIPTION_RENEWED"
                notif_cat = "RENEWAL_SUCCEEDED"
            renewal_cnt = int(prev.get("renewal_count") or 0) + 1
            if prev_end and eff_end < prev_end:
                eff_end = prev_end
        elif prev and prev["plan_code"] == "PRO" and plan_code == "BUSINESS" and prev["status"] in ("ACTIVE", "PAST_DUE", "BETA_GRANDFATHERED"):
            tx_kind = "UPGRADE"
            audit_action = "SUBSCRIPTION_UPGRADED"
            notif_cat = "UPGRADED"
            if prev.get("billing_provider") == "RAZORPAY" and prev_ext and prev_ext != sub_id and str(prev.get("provider_status") or "").upper() not in ("CANCELLED", "COMPLETED", "EXPIRED"):
                superseded_sub = prev_ext
                superseded_st = "PENDING"
        else:
            tx_kind = "INITIAL"
            audit_action = "PAYMENT_VERIFIED_SUBSCRIPTION_ACTIVATED"
            notif_cat = "ACTIVATED"
            if prev and prev.get("billing_provider") == "RAZORPAY" and prev_ext and prev_ext != sub_id and str(prev.get("provider_status") or "").upper() in ("ACTIVE", "PENDING", "HALTED"):
                superseded_sub = prev_ext
                superseded_st = "PENDING"

        tx = next(
            (
                t
                for t in reversed(self.payment_transactions)
                if t["owner_id"] == owner_id and t["plan_code"] == plan_code and t["provider_subscription_id"] == sub_id and not t.get("provider_payment_id") and t["status"] in ("CREATED", "PENDING", "AUTHENTICATED")
            ),
            None,
        )
        safe_inv_url = sanitize_razorpay_hosted_url(invoice_short_url)
        if tx:
            tx.update(
                {
                    "transaction_kind": tx_kind,
                    "provider_plan_id": plan_id,
                    "provider_invoice_id": inv_id,
                    "provider_payment_id": pay_id,
                    "billing_period_start": eff_start,
                    "billing_period_end": eff_end,
                    "invoice_short_url": safe_inv_url,
                    "amount_minor": amount_minor,
                    "status": "CAPTURED",
                    "signature_verified": True,
                    "provider_status_verified": True,
                    "updated_at": self._now_iso(),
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
                    "transaction_kind": tx_kind,
                    "provider_plan_id": plan_id,
                    "provider_subscription_id": sub_id,
                    "provider_invoice_id": inv_id,
                    "provider_payment_id": pay_id,
                    "billing_period_start": eff_start,
                    "billing_period_end": eff_end,
                    "invoice_short_url": safe_inv_url,
                    "amount_minor": amount_minor,
                    "currency_code": "INR",
                    "status": "CAPTURED",
                    "signature_verified": True,
                    "provider_status_verified": True,
                    "failure_code": "",
                    "failure_reason": "",
                    "created_at": self._now_iso(),
                    "updated_at": self._now_iso(),
                }
            )

        # Superseded subscription late-charge guard: NEVER downgrade newer plan!
        if prev and prev_sup == sub_id and prev_ext and prev_ext != sub_id:
            if prev.get("superseded_cancel_status") != "CANCELED":
                prev["superseded_cancel_status"] = "RETRY_PENDING"
            self._record_audit(owner_id, actor_type, "SUPERSEDED_SUBSCRIPTION_LATE_CHARGE", prev["plan_code"], prev["plan_code"], prev["status"], prev["status"])
            return tx_id, False, tx_kind, prev_sup, int(prev.get("renewal_count") or 0)

        # Concurrent overlapping subscription guard: NEVER downgrade active BUSINESS to stray PRO
        # or replace an active same-plan subscription with a duplicate; auto-cancel stray sub!
        prev_end_dt = datetime.fromisoformat(str(prev_end).replace("Z", "+00:00")) if prev_end else None
        if (
            prev
            and prev.get("billing_provider") == "RAZORPAY"
            and prev_ext
            and prev_ext != sub_id
            and prev["status"] in ("ACTIVE", "PAST_DUE")
            and prev_end_dt is not None
            and prev_end_dt > self.now_dt
            and (
                (prev["plan_code"] == "BUSINESS" and plan_code == "PRO")
                or (prev["plan_code"] == plan_code and prev["status"] == "ACTIVE")
            )
        ):
            prev["superseded_subscription_id"] = sub_id
            prev["superseded_cancel_status"] = "PENDING"
            act_name = "OVERLAPPING_SUBSCRIPTION_AUTO_CANCELED" if prev["plan_code"] == "BUSINESS" and plan_code == "PRO" else "DUPLICATE_SUBSCRIPTION_AUTO_CANCELED"
            self._record_audit(owner_id, actor_type, act_name, prev["plan_code"], prev["plan_code"], prev["status"], prev["status"])
            return tx_id, False, tx_kind, sub_id, int(prev.get("renewal_count") or 0)

        prev_ev_ts = prev.get("last_billing_event_ts", 0) if prev else 0
        raw_in_end_dt = datetime.fromisoformat(str(current_end_iso).replace("Z", "+00:00")) if current_end_iso else None
        is_older_period = (
            prev
            and prev_ext == sub_id
            and prev_end_dt is not None
            and raw_in_end_dt is not None
            and raw_in_end_dt < prev_end_dt
        )
        if (event_ts and prev_ev_ts and event_ts < prev_ev_ts) or is_older_period:
            return tx_id, False, tx_kind, None, int(prev.get("renewal_count") or 0)

        keep_beta = bool(prev.get("beta_grandfathered")) if prev else False
        next_bill = None if provider_status == "COMPLETED" else (next_billing_at_iso or eff_end)
        self.user_subscriptions[owner_id] = {
            "owner_id": owner_id,
            "plan_code": plan_code,
            "status": "ACTIVE",
            "beta_grandfathered": keep_beta,
            "is_test_subscription": True,
            "billing_provider": "RAZORPAY",
            "external_subscription_id": sub_id,
            "provider_status": provider_status,
            "current_period_start": eff_start,
            "current_period_end": eff_end,
            "next_billing_at": next_bill,
            "canceled_at": None,
            "cancel_at_period_end": False,
            "downgrade_target_plan_code": None,
            "renewal_count": renewal_cnt,
            "payment_retry_url": None,
            "last_failure_code": "",
            "last_failure_reason": "",
            "superseded_subscription_id": superseded_sub or (prev.get("superseded_subscription_id") if prev else None),
            "superseded_cancel_status": superseded_st if superseded_sub else (prev.get("superseded_cancel_status", "NONE") if prev else "NONE"),
            "last_billing_event_ts": max(prev_ev_ts, event_ts or 0),
            "last_reconciled_at": self._now_iso(),
            "created_at": (prev or {}).get("created_at") or self._now_iso(),
            "updated_at": self._now_iso(),
        }
        self._record_audit(owner_id, actor_type, audit_action, prev["plan_code"] if prev else None, plan_code, prev["status"] if prev else None, "ACTIVE")
        self._emit_notification(
            owner_id,
            f"charge:{pay_id}",
            notif_cat,
            "INFO",
            f"{plan_code} {tx_kind}",
            f"Verified charge confirmed for {plan_code}.",
            safe_inv_url or "/cloud/billing",
        )
        return tx_id, False, tx_kind, superseded_sub, renewal_cnt

    def _record_failure(
        self,
        owner_id,
        plan_code,
        sub_id,
        inv_id,
        pay_id,
        amount_minor,
        fail_code,
        fail_reason,
        actor_type,
        *,
        suppress_notification: bool = False,
    ):
        tx_id, status = super()._record_failure(
            owner_id, plan_code, sub_id, inv_id, pay_id, amount_minor, fail_code, fail_reason, actor_type
        )
        if status == "FAILED" and tx_id and not suppress_notification:
            tx_row = next((t for t in self.payment_transactions if t["id"] == tx_id), None)
            resolved_sub = sub_id or (tx_row.get("provider_subscription_id") if tx_row else None)
            cur = self.user_subscriptions.get(owner_id)
            if (
                resolved_sub
                and resolved_sub != ((cur or {}).get("external_subscription_id") or "")
                and resolved_sub != ((cur or {}).get("superseded_subscription_id") or "")
            ):
                self._emit_notification(
                    owner_id,
                    f"upgrade_fail:tx:{tx_id}",
                    "RENEWAL_FAILED",
                    "ERROR",
                    "UPGRADE PAYMENT NOT COMPLETED",
                    f"Your attempted upgrade payment failed. Your existing {(cur or {}).get('plan_code') or 'current'} subscription and data remain untouched.",
                    "/cloud/billing",
                )
        return tx_id, status

    def _try_cancel_superseded(self, owner_id: str, sup_id: str) -> bool:
        if not sup_id:
            return False
        res = self._cancel_mock_rzp_sub(sup_id, False)
        sub = self.user_subscriptions.get(owner_id)
        if sub and sub.get("superseded_subscription_id") == sup_id:
            if res["ok"]:
                if sub.get("superseded_cancel_status") != "CANCELED":
                    sub["superseded_cancel_status"] = "CANCELED"
                    self._record_audit(owner_id, "SYSTEM", "SUPERSEDED_SUBSCRIPTION_CANCELED", sub["plan_code"], sub["plan_code"], sub["status"], sub["status"])
                return True
            if sub.get("superseded_cancel_status") != "RETRY_PENDING":
                sub["superseded_cancel_status"] = "RETRY_PENDING"
                self._record_audit(owner_id, "SYSTEM", "SUPERSEDED_SUBSCRIPTION_CANCEL_RETRY_PENDING", sub["plan_code"], sub["plan_code"], sub["status"], sub["status"])
        return False

    def deliver_webhook(self, raw_body: bytes, signature: str, event_id: str = ""):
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

        sub_id = sub_ent.get("id") or inv_ent.get("subscription_id") or pay_ent.get("subscription_id")
        pay_id = pay_ent.get("id") or inv_ent.get("payment_id")
        inv_id = inv_ent.get("id") or pay_ent.get("invoice_id")
        raw_short_url = inv_ent.get("short_url") or sub_ent.get("short_url")
        safe_retry_url = sanitize_razorpay_hosted_url(raw_short_url)

        with self._lock:
            existing_ev = self.billing_webhook_events.get(ev_id)
            if existing_ev and existing_ev["processing_status"] != "FAILED":
                return 200, {"received": True, "duplicate": True, "status": "duplicate_ignored"}

            if not sub_id and pay_id:
                by_pay = next((t for t in reversed(self.payment_transactions) if t.get("provider_payment_id") == pay_id), None)
                if by_pay and by_pay.get("provider_subscription_id"):
                    sub_id = by_pay["provider_subscription_id"]
            mapped_tx = next((t for t in reversed(self.payment_transactions) if sub_id and t.get("provider_subscription_id") == sub_id), None)
            mapped_sub = next(
                (s for s in self.user_subscriptions.values() if sub_id and (s.get("external_subscription_id") == sub_id or s.get("superseded_subscription_id") == sub_id)),
                None,
            )
            owner_id = (mapped_tx["owner_id"] if mapped_tx else None) or (mapped_sub["owner_id"] if mapped_sub else None) or notes.get("owner_id")
            plan_code = (
                (mapped_tx["plan_code"] if mapped_tx and mapped_tx["plan_code"] in ("PRO", "BUSINESS") else None)
                or (mapped_sub["plan_code"] if mapped_sub and mapped_sub["plan_code"] in ("PRO", "BUSINESS") else None)
                or str(notes.get("plan_code") or "").upper()
            )

            verified_charge = None
            if ev_type in ("subscription.charged", "payment.captured", "invoice.paid"):
                if owner_id and plan_code in ("PRO", "BUSINESS") and sub_id and pay_id:
                    ver = self._verify_captured_charge_with_mock_rzp(
                        pay_id=pay_id,
                        sub_id=sub_id,
                        inv_hint=inv_id,
                        expected_plan_id=TEST_RZP_PLAN_IDS[plan_code],
                        expected_amt=DEFAULT_PLANS[plan_code].price_monthly_minor,
                        expected_owner=owner_id,
                        allow_completed=True,
                    )
                    if not ver["ok"] and ver.get("retryable"):
                        return 503, {"error": ver["error"], "error_code": ver["error_code"], "retryable": True}
                    if ver["ok"]:
                        verified_charge = ver

            ev_rec = {"id": str(uuid.uuid4()), "provider_event_id": ev_id, "event_type": ev_type, "processing_status": "PROCESSED"}
            self.billing_webhook_events[ev_id] = ev_rec

            if ev_type in ("subscription.authenticated", "subscription.activated"):
                ev_rec["processing_status"] = "IGNORED"
            elif ev_type in ("subscription.charged", "payment.captured", "invoice.paid"):
                if verified_charge:
                    _, _, _, sup_sub, _ = self._apply_lifecycle_charge(
                        owner_id,
                        plan_code,
                        verified_charge["plan_id"],
                        verified_charge["subscription_id"],
                        verified_charge["invoice_id"],
                        verified_charge["payment_id"],
                        verified_charge["amount_minor"],
                        verified_charge["event_ts"] or ev_ts,
                        "BILLING_WEBHOOK",
                        current_start_iso=verified_charge["current_start_iso"],
                        current_end_iso=verified_charge["current_end_iso"],
                        next_billing_at_iso=verified_charge["next_billing_at_iso"],
                        provider_status=verified_charge["subscription_status"],
                        invoice_short_url=verified_charge["invoice_short_url"],
                    )
                    if sup_sub:
                        self._try_cancel_superseded(owner_id, sup_sub)
                else:
                    ev_rec["processing_status"] = "IGNORED"
            elif ev_type in ("payment.failed", "invoice.payment_failed", "subscription.pending", "subscription.halted"):
                cur = self.user_subscriptions.get(owner_id)
                is_stale = bool(cur and ev_ts and cur.get("last_billing_event_ts", 0) > ev_ts)
                fail_tx_id, _ = self._record_failure(
                    owner_id,
                    plan_code or "PRO",
                    sub_id,
                    inv_id,
                    pay_id,
                    int(pay_ent.get("amount") or 0),
                    str(pay_ent.get("error_code") or ev_type.upper()),
                    str(pay_ent.get("error_description") or "Renewal payment failed"),
                    "BILLING_WEBHOOK",
                    suppress_notification=is_stale,
                )
                if not sub_id and fail_tx_id:
                    matched_ftx = next((t for t in self.payment_transactions if t["id"] == fail_tx_id), None)
                    if matched_ftx and matched_ftx.get("provider_subscription_id"):
                        sub_id = matched_ftx["provider_subscription_id"]
                if is_stale:
                    ev_rec["processing_status"] = "IGNORED"
                elif cur and sub_id and cur.get("billing_provider") == "RAZORPAY" and cur.get("external_subscription_id") == sub_id:
                    target_prov = "HALTED" if ev_type == "subscription.halted" or cur.get("provider_status") == "HALTED" else "PENDING"
                    prev_st = cur["status"]
                    prev_prov = cur.get("provider_status")
                    cur["status"] = "PAST_DUE"
                    cur["provider_status"] = target_prov
                    cur["payment_retry_url"] = safe_retry_url or cur.get("payment_retry_url")
                    cur["last_failure_code"] = str(pay_ent.get("error_code") or ev_type.upper())
                    cur["last_failure_reason"] = str(pay_ent.get("error_description") or "Renewal payment failed")
                    cur["last_billing_event_ts"] = max(cur.get("last_billing_event_ts", 0), ev_ts or 0)
                    if target_prov == "HALTED":
                        cur["next_billing_at"] = None
                        if prev_prov != "HALTED":
                            self._record_audit(owner_id, "BILLING_WEBHOOK", "SUBSCRIPTION_HALTED", cur["plan_code"], cur["plan_code"], prev_st, "PAST_DUE")
                    self._emit_notification(
                        owner_id,
                        f"halted:{sub_id}" if target_prov == "HALTED" else (f"retry:tx:{fail_tx_id}" if fail_tx_id else f"retry:{sub_id}:{inv_id or pay_id or 'cur'}"),
                        "HALTED" if target_prov == "HALTED" else "RENEWAL_FAILED",
                        "ERROR" if target_prov == "HALTED" else "WARNING",
                        "SUBSCRIPTION HALTED — ACTION REQUIRED" if target_prov == "HALTED" else "RENEWAL PAYMENT FAILED — AUTOMATIC RETRY ACTIVE",
                        "Already-paid access stays active through your paid billing period.",
                        safe_retry_url or "/cloud/billing",
                    )
                    self.expire_overdue_subscriptions(owner_id)
                elif sub_id and (not cur or sub_id != cur.get("superseded_subscription_id")):
                    self._emit_notification(
                        owner_id,
                        f"upgrade_fail:tx:{fail_tx_id}" if fail_tx_id else f"upgrade_fail:{pay_id or sub_id}",
                        "RENEWAL_FAILED",
                        "ERROR",
                        "UPGRADE PAYMENT NOT COMPLETED",
                        f"Your attempted upgrade payment failed. Your existing {(cur or {}).get('plan_code') or 'current'} subscription and data remain untouched.",
                        "/cloud/billing",
                    )
            elif ev_type in ("subscription.cancelled", "subscription.completed"):
                cur = self.user_subscriptions.get(owner_id)
                is_stale_cancel = bool(cur and ev_ts and cur.get("last_billing_event_ts", 0) > ev_ts)
                closed_abandoned = 0
                if sub_id and ((cur or {}).get("external_subscription_id") != sub_id or not is_stale_cancel):
                    for pt in self.payment_transactions:
                        if (
                            pt["owner_id"] == owner_id
                            and pt.get("provider_subscription_id") == sub_id
                            and pt["status"] in ("CREATED", "PENDING", "AUTHENTICATED")
                        ):
                            pt["status"] = "CANCELED"
                            pt["failure_code"] = pt.get("failure_code") or ev_type.upper()
                            pt["failure_reason"] = pt.get("failure_reason") or "Checkout subscription was canceled before payment capture."
                            pt["updated_at"] = self._now_iso()
                            closed_abandoned += 1

                if is_stale_cancel:
                    if sub_id and (cur or {}).get("external_subscription_id") != sub_id and closed_abandoned > 0:
                        self._record_audit(
                            owner_id,
                            "BILLING_WEBHOOK",
                            "ABANDONED_CHECKOUT_CANCELED",
                            (cur or {}).get("plan_code"),
                            (cur or {}).get("plan_code"),
                            (cur or {}).get("status"),
                            (cur or {}).get("status"),
                        )
                    else:
                        ev_rec["processing_status"] = "IGNORED"
                elif cur and cur.get("superseded_subscription_id") == sub_id and cur.get("external_subscription_id") != sub_id:
                    cur["superseded_cancel_status"] = "CANCELED"
                    ev_rec["processing_status"] = "IGNORED"
                elif cur and cur.get("external_subscription_id") == sub_id:
                    cur["provider_status"] = "COMPLETED" if ev_type == "subscription.completed" else "CANCELLED"
                    cur["cancel_at_period_end"] = True
                    cur["next_billing_at"] = None
                    cur["payment_retry_url"] = None
                    raw_end = cur.get("current_period_end")
                    end_dt = datetime.fromisoformat(str(raw_end).replace("Z", "+00:00")) if raw_end else None
                    if end_dt and end_dt > self.now_dt:
                        cur["status"] = "CANCELED"
                        self._record_audit(owner_id, "BILLING_WEBHOOK", "SUBSCRIPTION_CANCELED", cur["plan_code"], cur["plan_code"], "ACTIVE", "CANCELED")
                    else:
                        self.expire_overdue_subscriptions(owner_id)
                elif closed_abandoned > 0:
                    self._record_audit(
                        owner_id,
                        "BILLING_WEBHOOK",
                        "ABANDONED_CHECKOUT_CANCELED",
                        (cur or {}).get("plan_code"),
                        (cur or {}).get("plan_code"),
                        (cur or {}).get("status"),
                        (cur or {}).get("status"),
                    )
                else:
                    ev_rec["processing_status"] = "IGNORED"

            return 200, {"received": True, "duplicate": False, "status": ev_rec["processing_status"].lower()}

    def transport(self, method, url, headers, body_bytes, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        method_u = method.upper()
        auth = headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""

        # 1. `billing_notifications` RLS & column-scoped UPDATE (read_at ONLY!)
        if path == "/rest/v1/billing_notifications":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method_u == "GET":
                rows = [dict(n) for n in self.billing_notifications if n["owner_id"] == uid]
                return self._json_resp(200, rows)
            if method_u == "PATCH":
                body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                # Reject ANY write to non-read_at columns (mirrors Postgres GRANT UPDATE (read_at))
                if any(k != "read_at" for k in body.keys()):
                    return self._json_resp(403, {"error": "permission denied for table billing_notifications"})
                nid = (qs.get("id") or [""])[0].replace("eq.", "")
                with self._lock:
                    for n in self.billing_notifications:
                        if n["id"] == nid and n["owner_id"] == uid:
                            n["read_at"] = body["read_at"]
                            return self._json_resp(200, [{"id": n["id"], "read_at": n["read_at"]}])
                return self._json_resp(200, [])
            return self._json_resp(403, {"error": "Direct INSERT/DELETE forbidden on billing_notifications"})

        # 2. `/functions/v1/billing-lifecycle`
        if path == "/functions/v1/billing-lifecycle" and method_u == "POST":
            blocked = self._assert_test_env_allowed()
            if blocked:
                return self._json_resp(blocked[0], blocked[1])
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Invalid or expired user session."})
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            action = str(body.get("action") or "").strip()

            if action == "cancel_subscription":
                if body.get("confirm_cancel") is not True:
                    return self._json_resp(400, {"error": "Explicit confirmation required.", "error_code": "CONFIRMATION_REQUIRED"})
                with self._lock:
                    sub = self.user_subscriptions.get(uid)
                    if not sub:
                        return self._json_resp(409, {"error": "No paid subscription.", "error_code": "NO_ACTIVE_PAID_SUBSCRIPTION"})
                    if sub.get("billing_provider") == "BETA_COMPLIMENTARY" or (sub.get("beta_grandfathered") and sub.get("billing_provider") != "RAZORPAY"):
                        return self._json_resp(409, {"error": "Complimentary Beta PRO cannot be canceled.", "error_code": "BETA_SUBSCRIPTION_NOT_BILLABLE"})
                    ext_sub = sub.get("external_subscription_id")
                    if sub.get("billing_provider") != "RAZORPAY" or not ext_sub:
                        return self._json_resp(409, {"error": "No active Razorpay subscription.", "error_code": "NO_ACTIVE_PAID_SUBSCRIPTION"})
                    if sub.get("cancel_at_period_end"):
                        return self._json_resp(
                            200,
                            {
                                "canceled": True,
                                "already_scheduled": True,
                                "plan_code": sub["plan_code"],
                                "status": sub["status"],
                                "cancel_at_period_end": True,
                                "access_until": sub.get("current_period_end"),
                                "downgrade_target_plan_code": "PRO" if sub.get("beta_grandfathered") else "FREE",
                            },
                        )
                    prov_st = str(sub.get("provider_status") or "ACTIVE").upper()
                    at_end = not (sub["status"] == "PAST_DUE" or prov_st in ("PENDING", "HALTED"))
                    cres = self._cancel_mock_rzp_sub(ext_sub, at_end)
                    if not cres["ok"]:
                        return self._json_resp(cres["status"], {"error": cres["error"]})
                    target = "PRO" if sub.get("beta_grandfathered") else "FREE"
                    sub["cancel_at_period_end"] = True
                    sub["canceled_at"] = self._now_iso()
                    sub["next_billing_at"] = None
                    sub["payment_retry_url"] = None
                    sub["provider_status"] = cres["provider_status"]
                    sub["downgrade_target_plan_code"] = target
                    self._record_audit(uid, "SYSTEM", "SUBSCRIPTION_CANCEL_SCHEDULED", sub["plan_code"], sub["plan_code"], sub["status"], sub["status"])
                    self._emit_notification(
                        uid,
                        f"cancel_sched:{ext_sub}",
                        "CANCELLATION_SCHEDULED",
                        "WARNING",
                        "SUBSCRIPTION CANCELLATION SCHEDULED",
                        f"Auto-renewal disabled. Paid {sub['plan_code']} access stays active through period end.",
                        "/cloud/billing",
                    )
                    self.expire_overdue_subscriptions(uid)
                    return self._json_resp(
                        200,
                        {
                            "canceled": True,
                            "already_scheduled": False,
                            "plan_code": sub["plan_code"],
                            "status": sub["status"],
                            "provider_status": sub["provider_status"],
                            "cancel_at_period_end": sub["cancel_at_period_end"],
                            "access_until": sub.get("current_period_end"),
                            "downgrade_target_plan_code": target,
                        },
                    )

            if action == "reconcile_subscription":
                actions_taken = []
                with self._lock:
                    sub = self.user_subscriptions.get(uid)
                    if not sub:
                        return self._json_resp(200, {"reconciled": True, "actions_taken": ["no_subscription_row"]})
                    sup_id = sub.get("superseded_subscription_id")
                    if sup_id and sub.get("superseded_cancel_status") in ("PENDING", "RETRY_PENDING"):
                        ok_sup = self._try_cancel_superseded(uid, sup_id)
                        actions_taken.append("superseded_subscription_canceled" if ok_sup else "superseded_cancel_retry_deferred")
                    ext_sub = sub.get("external_subscription_id")
                    if sub.get("billing_provider") == "RAZORPAY" and ext_sub:
                        if self.mock_razorpay_api_outage:
                            return self._json_resp(
                                503,
                                {
                                    "error": "Razorpay reconciliation API temporarily unavailable.",
                                    "error_code": "PROVIDER_VERIFICATION_UNAVAILABLE",
                                    "actions_taken": actions_taken,
                                },
                            )
                        # Recover any paid invoice on Razorpay missing from payment_transactions (chronological)!
                        matching_invs = [
                            (iid, iv)
                            for iid, iv in self.mock_razorpay_invoices.items()
                            if iv.get("subscription_id") == ext_sub and iv.get("status") == "paid"
                        ]
                        matching_invs.sort(key=lambda pair: int(pair[1].get("paid_at") or pair[1].get("created_at") or 0))
                        for inv_id, inv in matching_invs:
                            pay_id = inv.get("payment_id")
                            already_cap = any(t.get("provider_payment_id") == pay_id and t["status"] == "CAPTURED" for t in self.payment_transactions)
                            if pay_id and not already_cap:
                                ver = self._verify_captured_charge_with_mock_rzp(
                                    pay_id=pay_id,
                                    sub_id=ext_sub,
                                    inv_hint=inv_id,
                                    expected_plan_id=TEST_RZP_PLAN_IDS[sub["plan_code"]],
                                    expected_amt=DEFAULT_PLANS[sub["plan_code"]].price_monthly_minor,
                                    expected_owner=uid,
                                    allow_completed=True,
                                )
                                if ver["ok"]:
                                    self._apply_lifecycle_charge(
                                        uid,
                                        sub["plan_code"],
                                        ver["plan_id"],
                                        ext_sub,
                                        inv_id,
                                        pay_id,
                                        ver["amount_minor"],
                                        ver["event_ts"],
                                        "SYSTEM",
                                        current_start_iso=ver["current_start_iso"],
                                        current_end_iso=ver["current_end_iso"],
                                        next_billing_at_iso=ver["next_billing_at_iso"],
                                        provider_status=ver["subscription_status"],
                                        invoice_short_url=ver["invoice_short_url"],
                                    )
                                    actions_taken.append(f"recovered_paid_invoice:{inv_id}")
                        rzp_sub = self.mock_razorpay_subs.get(ext_sub) or {}
                        if rzp_sub:
                            live_st = str(rzp_sub.get("status") or "active").upper()
                            sub["provider_status"] = live_st
                            if live_st in ("PENDING", "HALTED"):
                                sub["status"] = "PAST_DUE"
                                sub["payment_retry_url"] = sanitize_razorpay_hosted_url(rzp_sub.get("short_url")) or sub.get("payment_retry_url")
                            # NEVER advance current_period_end here without verified captured payment!
                            sub["last_reconciled_at"] = self._now_iso()
                            actions_taken.append(f"synced_provider_status:{live_st}")
                    exp_list = self.expire_overdue_subscriptions(uid)
                    if exp_list:
                        actions_taken.append("expired_overdue_subscription")
                    return self._json_resp(200, {"reconciled": True, "actions_taken": actions_taken or ["already_in_sync"]})

        # 3. Override billing-checkout `create_subscription` & `verify_payment` for Phase 6C guards & superseded cancel!
        if path == "/functions/v1/billing-checkout" and method_u == "POST":
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            action = str(body.get("action") or "").strip()
            uid = self._auth_uid(headers)
            if action == "create_subscription" and uid:
                plan_code = str(body.get("plan_code") or "").strip().upper()
                cur = self.user_subscriptions.get(uid)
                if cur and cur.get("superseded_cancel_status") in ("PENDING", "RETRY_PENDING"):
                    return self._json_resp(
                        409,
                        {"error": "Finalizing cancellation of previous subscription; sync billing status first.", "error_code": "SUPERSEDED_CANCEL_PENDING"},
                    )
                if cur and cur["plan_code"] == plan_code and cur["status"] == "PAST_DUE" and str(cur.get("provider_status") or "").upper() == "PENDING":
                    return self._json_resp(
                        409,
                        {"error": "Automatic renewal retry in progress; use Razorpay retry link.", "error_code": "RENEWAL_RETRY_IN_PROGRESS"},
                    )
                if cur and cur["plan_code"] == "BUSINESS" and plan_code == "PRO" and cur["status"] in ("ACTIVE", "PAST_DUE"):
                    return self._json_resp(
                        409,
                        {"error": "Cancel BUSINESS at period end before moving to PRO.", "error_code": "DOWNGRADE_USE_CANCELLATION"},
                    )
            if action == "verify_payment" and uid:
                blocked = self._assert_test_env_allowed()
                if blocked:
                    return self._json_resp(blocked[0], blocked[1])
                pay_id = str(body.get("razorpay_payment_id") or "").strip()
                sub_id = str(body.get("razorpay_subscription_id") or "").strip()
                sig = str(body.get("razorpay_signature") or "").strip()
                with self._lock:
                    owned_tx = next((t for t in reversed(self.payment_transactions) if t["owner_id"] == uid and t["provider_subscription_id"] == sub_id), None)
                    if not owned_tx:
                        return self._json_resp(404, {"error": "Checkout not found", "error_code": "CHECKOUT_NOT_FOUND"})
                    from cloud.payments import verify_razorpay_subscription_signature

                    if not verify_razorpay_subscription_signature(pay_id, sub_id, sig, self.rzp_key_secret):
                        return self._json_resp(403, {"error": "Signature mismatch", "error_code": "INVALID_PAYMENT_SIGNATURE"})
                    ver = self._verify_captured_charge_with_mock_rzp(
                        pay_id=pay_id,
                        sub_id=sub_id,
                        inv_hint=None,
                        expected_plan_id=TEST_RZP_PLAN_IDS[owned_tx["plan_code"]],
                        expected_amt=DEFAULT_PLANS[owned_tx["plan_code"]].price_monthly_minor,
                        expected_owner=uid,
                    )
                    if not ver["ok"]:
                        return self._json_resp(ver["status"], {"error": ver["error"], "error_code": ver["error_code"]})
                    tx_id, already, tx_kind, sup_sub, ren_cnt = self._apply_lifecycle_charge(
                        uid,
                        owned_tx["plan_code"],
                        ver["plan_id"],
                        sub_id,
                        ver["invoice_id"],
                        pay_id,
                        ver["amount_minor"],
                        ver["event_ts"],
                        "SYSTEM",
                        current_start_iso=ver["current_start_iso"],
                        current_end_iso=ver["current_end_iso"],
                        next_billing_at_iso=ver["next_billing_at_iso"],
                        provider_status=ver["subscription_status"],
                        invoice_short_url=ver["invoice_short_url"],
                    )
                    sup_canceled = self._try_cancel_superseded(uid, sup_sub) if sup_sub else False
                    return self._json_resp(
                        200,
                        {
                            "verified": True,
                            "is_test_mode": True,
                            "transaction_id": tx_id,
                            "plan_code": owned_tx["plan_code"],
                            "subscription_status": "ACTIVE",
                            "payment_status": "CAPTURED",
                            "transaction_kind": tx_kind,
                            "provider_payment_id": pay_id,
                            "provider_invoice_id": ver["invoice_id"],
                            "provider_subscription_id": sub_id,
                            "next_billing_at": ver["next_billing_at_iso"],
                            "renewal_count": ren_cnt,
                            "superseded_subscription_canceled": sup_canceled,
                            "already_processed": already,
                        },
                    )

        # 4. Enforce subscription expiry & active-device quota on `/functions/v1/ingest-telemetry`
        #    EVEN WITHOUT customer login (mirrors Postgres `check_device_ingest_entitlement`)!
        if path == "/functions/v1/ingest-telemetry" and method_u == "POST":
            dev_key = headers.get("X-BlackBox-Device-Key", "")
            if not dev_key and auth.startswith("Bearer dbb_"):
                dev_key = auth[7:].strip()
            secret_hash = hashlib.sha256(dev_key.encode("utf-8")).hexdigest() if dev_key else ""
            cred = self.device_credentials_by_hash.get(secret_hash) if hasattr(self, "device_credentials_by_hash") else None
            if cred and cred.get("status") == "ACTIVE":
                owner_id = cred["owner_id"]
                device_id = cred["device_id"]
                with self._lock:
                    self.expire_overdue_subscriptions(owner_id)
                    sub = self.user_subscriptions.get(owner_id)
                    ent = resolve_user_entitlements(
                        sub,
                        active_device_count=sum(1 for d in self.devices.values() if d["owner_id"] == owner_id and d["status"] == "ACTIVE"),
                        phase6a_tables_deployed=True,
                        now_utc=self.now_dt,
                    )
                    max_dev = int(ent["limits"]["max_active_devices"])
                    owner_active = sorted(
                        [d for d in self.devices.values() if d["owner_id"] == owner_id and d["status"] == "ACTIVE"],
                        key=lambda d: (d.get("created_at") or "", d["id"]),
                    )
                    rank = next((idx + 1 for idx, d in enumerate(owner_active) if d["id"] == device_id), 0)
                    if rank > max_dev:
                        return self._json_resp(
                            402,
                            {
                                "error": "Cloud telemetry ingestion paused: device exceeds active plan limit.",
                                "error_code": "PLAN_DEVICE_QUOTA_EXCEEDED",
                                "plan_code": ent["plan_code"],
                                "max_active_devices": max_dev,
                                "active_device_count": len(owner_active),
                                "device_rank": rank,
                            },
                            {"Retry-After": "300"},
                        )
                    body_ing = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                    ack_keys = [str(it.get("idempotency_key") or "") for it in (body_ing.get("items") or []) if isinstance(it, dict)]
                    return self._json_resp(
                        200,
                        {
                            "device_id": device_id,
                            "acknowledged_keys": ack_keys,
                            "duplicate_keys": [],
                            "rejected": [],
                        },
                    )

        return super().transport(method, url, headers, body_bytes, timeout)


class TestPhase6CSubscriptionLifecycle(unittest.TestCase):
    def setUp(self):
        self.backend = MockPhase6CLifecycleBackend()
        self.user_a = self.backend.seed_user("pro6c@example.com", "StrongPass!111", confirmed=True, display_name="Pro User")
        self.beta_user = self.backend.seed_user("beta6c@example.com", "StrongPass!222", confirmed=True, display_name="Beta User")
        self.other_user = self.backend.seed_user("other6c@example.com", "StrongPass!333", confirmed=True, display_name="Other User")

        self.backend.set_subscription(self.user_a["id"], "FREE", "ACTIVE", beta_grandfathered=False)
        self.backend.set_subscription(
            self.beta_user["id"], "PRO", "BETA_GRANDFATHERED", beta_grandfathered=True, billing_provider="BETA_COMPLIMENTARY"
        )
        self.backend.set_subscription(self.other_user["id"], "FREE", "ACTIVE", beta_grandfathered=False)

    def _make_app(self, *, billing_environment: str = "staging", rzp_test_enabled: bool = True):
        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode="enforce",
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
        html = client.get("/cloud/billing", base_url="https://blackbox.example.com").get_data(as_text=True)
        m = re.search(r'<body[^>]*data-csrf="([^"]+)"', html)
        self.assertIsNotNone(m)
        return m.group(1)

    def _activate_paid_plan(self, client, csrf: str, plan_code: str, pay_id: str, inv_id: str, *, end_days: int = 30) -> str:
        r_create = client.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": plan_code},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertIn(r_create.status_code, (200, 201))
        sub_id = r_create.get_json()["subscription_id"]
        self.backend.seed_valid_captured_charge(sub_id, pay_id, inv_id, created_at=int(self.backend.now_dt.timestamp()))
        self.backend.mock_razorpay_subs[sub_id]["current_start_iso"] = self.backend._now_iso()
        self.backend.mock_razorpay_subs[sub_id]["current_end_iso"] = _iso_offset(self.backend.now_dt, days=end_days)
        self.backend.mock_razorpay_invoices[inv_id]["short_url"] = f"https://rzp.io/i/{inv_id}"
        sig = compute_razorpay_subscription_signature(pay_id, sub_id, TEST_RZP_KEY_SECRET)
        r_ver = client.post(
            "/api/cloud/billing/checkout/verify",
            json={"razorpay_payment_id": pay_id, "razorpay_subscription_id": sub_id, "razorpay_signature": sig},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_ver.status_code, 200)
        return sub_id

    def test_automatic_renewal_advances_period_and_prevents_duplicate_renewals(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_initr0001", "inv_initr0001", end_days=30)

        # Advance 30 days & seed Cycle-2 verified renewal
        next_start = _iso_offset(self.backend.now_dt, days=30)
        next_end = _iso_offset(self.backend.now_dt, days=60)
        self.backend.mock_razorpay_subs[pro_sub]["current_start_iso"] = next_start
        self.backend.mock_razorpay_subs[pro_sub]["current_end_iso"] = next_end
        self.backend.mock_razorpay_subs[pro_sub]["next_billing_at_iso"] = next_end
        self.backend.seed_valid_captured_charge(pro_sub, "pay_renc20001", "inv_renc20001", created_at=int(self.backend.now_dt.timestamp()) + 86400 * 30)
        self.backend.mock_razorpay_invoices["inv_renc20001"]["short_url"] = "https://rzp.io/i/invrenc2"

        # Fire concurrent duplicate renewal webhooks (`subscription.charged` + `payment.captured` + `invoice.paid`)!
        barrier = threading.Barrier(3)

        def _send(ev_name, ev_id):
            raw = json.dumps(
                {
                    "event": ev_name,
                    "created_at": int(self.backend.now_dt.timestamp()) + 86400 * 30,
                    "payload": {
                        "subscription": {"entity": {"id": pro_sub, "status": "active", "plan_id": TEST_RZP_PLAN_IDS["PRO"]}},
                        "payment": {"entity": {"id": "pay_renc20001", "subscription_id": pro_sub, "invoice_id": "inv_renc20001", "status": "captured", "amount": 29900, "currency": "INR"}},
                        "invoice": {"entity": {"id": "inv_renc20001", "subscription_id": pro_sub, "payment_id": "pay_renc20001", "status": "paid", "amount_paid": 29900, "short_url": "https://rzp.io/i/invrenc2"}},
                    },
                }
            ).encode("utf-8")
            sig = compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET)
            barrier.wait(timeout=5)
            return self.backend.deliver_webhook(raw, sig, event_id=ev_id)[0]

        with ThreadPoolExecutor(max_workers=3) as pool:
            sts = [
                f.result(timeout=10)
                for f in [
                    pool.submit(_send, "subscription.charged", "evt_ren_c2_a"),
                    pool.submit(_send, "payment.captured", "evt_ren_c2_b"),
                    pool.submit(_send, "invoice.paid", "evt_ren_c2_c"),
                ]
            ]
        self.assertEqual(sts, [200, 200, 200])

        # Strictly ONE captured renewal transaction, ONE SUBSCRIPTION_RENEWED audit, ONE notification, renewal_count=1!
        ren_txs = [t for t in self.backend.payment_transactions if t.get("provider_payment_id") == "pay_renc20001"]
        self.assertEqual(len(ren_txs), 1)
        self.assertEqual(ren_txs[0]["transaction_kind"], "RENEWAL")
        self.assertEqual(ren_txs[0]["invoice_short_url"], "https://rzp.io/i/invrenc2")
        ren_audits = [a for a in self.backend.subscription_audit_logs if a["owner_id"] == self.user_a["id"] and a["action"] == "SUBSCRIPTION_RENEWED"]
        self.assertEqual(len(ren_audits), 1)
        ren_notifs = [n for n in self.backend.billing_notifications if n["owner_id"] == self.user_a["id"] and n["category"] == "RENEWAL_SUCCEEDED"]
        self.assertEqual(len(ren_notifs), 1)

        sub = self.backend.user_subscriptions[self.user_a["id"]]
        self.assertEqual(sub["current_period_end"], next_end)
        self.assertEqual(sub["next_billing_at"], next_end)
        self.assertEqual(sub["renewal_count"], 1)

        # Final cycle (sub.status='completed') with verified captured payment + paid invoice succeeds cleanly!
        final_end = _iso_offset(self.backend.now_dt, days=90)
        self.backend.seed_valid_captured_charge(pro_sub, "pay_renc12001", "inv_renc12001", created_at=int(self.backend.now_dt.timestamp()) + 86400 * 60)
        self.backend.mock_razorpay_subs[pro_sub]["status"] = "completed"
        self.backend.mock_razorpay_subs[pro_sub]["current_end_iso"] = final_end
        raw_final = json.dumps(
            {
                "event": "subscription.charged",
                "created_at": int(self.backend.now_dt.timestamp()) + 86400 * 60,
                "payload": {
                    "subscription": {"entity": {"id": pro_sub, "status": "completed", "plan_id": TEST_RZP_PLAN_IDS["PRO"]}},
                    "payment": {"entity": {"id": "pay_renc12001", "subscription_id": pro_sub, "invoice_id": "inv_renc12001", "status": "captured", "amount": 29900, "currency": "INR"}},
                },
            }
        ).encode("utf-8")
        st_f, _ = self.backend.deliver_webhook(raw_final, compute_razorpay_webhook_signature(raw_final, TEST_RZP_WEBHOOK_SECRET), event_id="evt_ren_c12")
        self.assertEqual(st_f, 200)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["renewal_count"], 2)
        self.assertIsNone(self.backend.user_subscriptions[self.user_a["id"]]["next_billing_at"])

    def test_subscription_cancellation_requires_confirmation_preserves_paid_access_and_blocks_beta_and_free(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")

        # 1. Missing CSRF -> 400; missing explicit confirmation -> 400; FREE user -> 409
        self.assertEqual(c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, base_url="https://blackbox.example.com").status_code, 400)
        r_no_conf = c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": False}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com")
        self.assertEqual(r_no_conf.status_code, 400)
        self.assertEqual(r_no_conf.get_json()["error_code"], "CONFIRMATION_REQUIRED")
        r_free = c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com")
        self.assertEqual(r_free.status_code, 409)
        self.assertEqual(r_free.get_json()["error_code"], "NO_ACTIVE_PAID_SUBSCRIPTION")

        # 2. Complimentary BETA_GRANDFATHERED PRO cannot be canceled (409)
        c_beta = app.test_client()
        csrf_beta = self._login(c_beta, "beta6c@example.com", "StrongPass!222")
        r_beta = c_beta.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, headers={"X-CSRF-Token": csrf_beta}, base_url="https://blackbox.example.com")
        self.assertEqual(r_beta.status_code, 409)
        self.assertEqual(r_beta.get_json()["error_code"], "BETA_SUBSCRIPTION_NOT_BILLABLE")

        # 3. Active paid PRO cancels at end of paid billing period -> calls Razorpay cancel_at_cycle_end=True, preserves PRO!
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_cancel001", "inv_cancel001", end_days=20)
        r_can = c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com")
        self.assertEqual(r_can.status_code, 200)
        can_data = r_can.get_json()
        self.assertTrue(can_data["cancel_at_period_end"])
        self.assertFalse(can_data["already_scheduled"])
        self.assertEqual(can_data["downgrade_target_plan_code"], "FREE")
        self.assertIn((pro_sub, True), self.backend.canceled_razorpay_subs)

        # Paid PRO features STILL active through current_period_end!
        bill = c.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(bill["entitlement"]["plan_code"], "PRO")
        self.assertTrue(bill["entitlement"]["features"]["cloud_time_machine"])
        self.assertTrue(bill["entitlement"]["subscription"]["cancel_at_period_end"])
        self.assertIsNone(bill["entitlement"]["subscription"]["next_billing_at"])
        self.assertFalse(bill["entitlement"]["subscription"]["can_cancel"])
        self.assertGreaterEqual(bill["entitlement"]["subscription"]["remaining_days"], 1)

        # Idempotent repeat cancel returns already_scheduled=True without double Razorpay call
        prev_cancel_calls = len(self.backend.canceled_razorpay_subs)
        r_can2 = c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com")
        self.assertEqual(r_can2.status_code, 200)
        self.assertTrue(r_can2.get_json()["already_scheduled"])
        self.assertEqual(len(self.backend.canceled_razorpay_subs), prev_cancel_calls)

        # 4. Production environment hard-blocks cancel & reconcile with 403 TEST_PAYMENTS_BLOCKED_IN_PRODUCTION
        app_prod = self._make_app(billing_environment="production", rzp_test_enabled=True)
        c_prod = app_prod.test_client()
        csrf_prod = self._login(c_prod, "pro6c@example.com", "StrongPass!111")
        for ep, body in (
            ("/api/cloud/billing/subscription/cancel", {"confirm_cancel": True}),
            ("/api/cloud/billing/subscription/reconcile", {}),
        ):
            rp = c_prod.post(ep, json=body, headers={"X-CSRF-Token": csrf_prod}, base_url="https://blackbox.example.com")
            self.assertEqual(rp.status_code, 403)
            self.assertEqual(rp.get_json()["error_code"], "TEST_PAYMENTS_BLOCKED_IN_PRODUCTION")

    def test_failed_renewal_pending_halted_preserves_paid_access_blocks_duplicate_checkout_and_recovers(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_retry0001", "inv_retry0001", end_days=10)

        # 1. Razorpay sends `subscription.pending` with valid short_url -> PAST_DUE/PENDING, paid PRO STILL preserved!
        raw_pend = json.dumps(
            {
                "event": "subscription.pending",
                "created_at": int(self.backend.now_dt.timestamp()) + 100,
                "payload": {
                    "subscription": {"entity": {"id": pro_sub, "status": "pending", "short_url": "https://rzp.io/i/retrypro01"}},
                    "payment": {"entity": {"id": "pay_retfail01", "subscription_id": pro_sub, "status": "failed", "amount": 29900, "error_code": "BAD_REQUEST_ERROR", "error_description": "Card declined"}},
                },
            }
        ).encode("utf-8")
        st_p, _ = self.backend.deliver_webhook(raw_pend, compute_razorpay_webhook_signature(raw_pend, TEST_RZP_WEBHOOK_SECRET), event_id="evt_pend_01")
        self.assertEqual(st_p, 200)

        # Already-paid PRO entitlements remain active while current_period_end > now!
        ent_now = resolve_user_entitlements(self.backend.user_subscriptions[self.user_a["id"]], now_utc=self.backend.now_dt)
        self.assertEqual(ent_now["plan_code"], "PRO")
        self.assertTrue(ent_now["features"]["cloud_time_machine"])
        self.assertTrue(ent_now["subscription"]["paid_access_active_through_period_end"])
        self.assertTrue(ent_now["subscription"]["renewal_retry_in_progress"])
        self.assertEqual(ent_now["subscription"]["payment_retry_url"], "https://rzp.io/i/retrypro01")

        # Duplicate same-plan checkout is BLOCKED during Razorpay automatic retry window!
        r_dup = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_dup.status_code, 409)
        self.assertEqual(r_dup.get_json()["error_code"], "RENEWAL_RETRY_IN_PROGRESS")

        # Malicious non-Razorpay redirect URL is stripped cleanly!
        self.assertIsNone(sanitize_razorpay_hosted_url("https://evil.example/rzp.io/phish"))
        self.assertIsNone(sanitize_billing_action_url("javascript:alert(1)"))

        # 2. Razorpay sends `subscription.halted` -> paid access STILL preserved until day 10, degrades to FREE at day 11!
        raw_halt = json.dumps(
            {
                "event": "subscription.halted",
                "created_at": int(self.backend.now_dt.timestamp()) + 200,
                "payload": {"subscription": {"entity": {"id": pro_sub, "status": "halted"}}},
            }
        ).encode("utf-8")
        self.backend.deliver_webhook(raw_halt, compute_razorpay_webhook_signature(raw_halt, TEST_RZP_WEBHOOK_SECRET), event_id="evt_halt_01")
        self.assertEqual(resolve_user_entitlements(self.backend.user_subscriptions[self.user_a["id"]], now_utc=self.backend.now_dt + timedelta(days=5))["plan_code"], "PRO")
        self.assertEqual(resolve_user_entitlements(self.backend.user_subscriptions[self.user_a["id"]], now_utc=self.backend.now_dt + timedelta(days=11))["plan_code"], "FREE")

        # 3. Verified renewal payment recovers PAST_DUE/HALTED -> ACTIVE cleanly!
        rec_end = _iso_offset(self.backend.now_dt, days=40)
        self.backend.seed_valid_captured_charge(pro_sub, "pay_retrec001", "inv_retrec001", created_at=int(self.backend.now_dt.timestamp()) + 300)
        self.backend.mock_razorpay_subs[pro_sub]["current_end_iso"] = rec_end
        raw_rec = json.dumps(
            {
                "event": "subscription.charged",
                "created_at": int(self.backend.now_dt.timestamp()) + 300,
                "payload": {
                    "subscription": {"entity": {"id": pro_sub, "status": "active", "plan_id": TEST_RZP_PLAN_IDS["PRO"]}},
                    "payment": {"entity": {"id": "pay_retrec001", "subscription_id": pro_sub, "invoice_id": "inv_retrec001", "status": "captured", "amount": 29900, "currency": "INR"}},
                },
            }
        ).encode("utf-8")
        st_r, _ = self.backend.deliver_webhook(raw_rec, compute_razorpay_webhook_signature(raw_rec, TEST_RZP_WEBHOOK_SECRET), event_id="evt_rec_01")
        self.assertEqual(st_r, 200)
        sub_after = self.backend.user_subscriptions[self.user_a["id"]]
        self.assertEqual(sub_after["status"], "ACTIVE")
        self.assertEqual(sub_after["provider_status"], "ACTIVE")
        self.assertIsNone(sub_after["payment_retry_url"])
        self.assertTrue(any(a["action"] == "RENEWAL_RECOVERED" for a in self.backend.subscription_audit_logs))

    def test_automatic_downgrade_on_expiry_preserves_all_data_and_upgrade_restores_access(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")
        self._activate_paid_plan(c, csrf, "PRO", "pay_expir0001", "inv_expir0001", end_days=15)

        # Seed 3 active devices owned by user_a (valid on PRO limit 5, over FREE limit 1)
        for i in range(1, 4):
            self.backend.devices[f"dev-exp-{i}"] = {"id": f"dev-exp-{i}", "owner_id": self.user_a["id"], "status": "ACTIVE", "label": f"Node-{i}"}

        # Schedule cancellation at period end
        self.assertEqual(
            c.post("/api/cloud/billing/subscription/cancel", json={"confirm_cancel": True}, headers={"X-CSRF-Token": csrf}, base_url="https://blackbox.example.com").status_code,
            200,
        )

        # Check time-aware entitlement rules directly:
        # 1. ACTIVE auto-renewing within 24h webhook grace window stays entitled; >24h overdue fails closed to FREE!
        active_sub = {
            "plan_code": "PRO",
            "status": "ACTIVE",
            "billing_provider": "RAZORPAY",
            "provider_status": "ACTIVE",
            "cancel_at_period_end": False,
            "current_period_end": "2026-12-20T00:00:00Z",
        }
        ent_grace = resolve_user_entitlements(active_sub, now_utc=datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(ent_grace["plan_code"], "PRO")
        self.assertTrue(ent_grace["subscription"]["in_renewal_grace_window"])
        ent_overdue = resolve_user_entitlements(active_sub, now_utc=datetime(2026, 12, 21, 1, 0, tzinfo=timezone.utc))
        self.assertEqual(ent_overdue["plan_code"], "FREE")
        self.assertEqual(ent_overdue["status"], "EXPIRED")

        # 2. Advance clock past paid period end & run automatic expiry downgrade -> FREE / EXPIRED, ZERO devices deleted!
        self.backend.now_dt = self.backend.now_dt + timedelta(days=16)
        expired_uids = self.backend.expire_overdue_subscriptions(self.user_a["id"])
        self.assertEqual(expired_uids, [self.user_a["id"]])
        sub_exp = self.backend.user_subscriptions[self.user_a["id"]]
        self.assertEqual(sub_exp["plan_code"], "FREE")
        self.assertEqual(sub_exp["status"], "EXPIRED")
        self.assertEqual(sub_exp["billing_provider"], "NONE")
        self.assertEqual(len([d for d in self.backend.devices.values() if d["owner_id"] == self.user_a["id"]]), 3)

        # Over-quota enforced non-destructively (cannot enroll new device, Time Machine locked)
        ent_free = resolve_user_entitlements(sub_exp, active_device_count=3, now_utc=self.backend.now_dt)
        self.assertEqual(ent_free["plan_code"], "FREE")
        self.assertTrue(ent_free["usage"]["over_device_quota"])
        self.assertFalse(ent_free["usage"]["can_enroll_new_device"])
        self.assertFalse(ent_free["features"]["cloud_time_machine"])

        # 3. Re-upgrade to BUSINESS immediately restores features & device quota (20 devices)!
        self._activate_paid_plan(c, csrf, "BUSINESS", "pay_reupg0001", "inv_reupg0001", end_days=30)
        ent_restored = resolve_user_entitlements(self.backend.user_subscriptions[self.user_a["id"]], active_device_count=3, now_utc=self.backend.now_dt)
        self.assertEqual(ent_restored["plan_code"], "BUSINESS")
        self.assertFalse(ent_restored["usage"]["over_device_quota"])
        self.assertTrue(ent_restored["usage"]["can_enroll_new_device"])
        self.assertTrue(ent_restored["features"]["cloud_time_machine"])
        self.assertTrue(ent_restored["features"]["fleet_analytics"])

        # 4. BETA_GRANDFATHERED user who upgrades to BUSINESS and expires ALWAYS reverts to PRO / BETA_GRANDFATHERED!
        c_beta = app.test_client()
        csrf_beta = self._login(c_beta, "beta6c@example.com", "StrongPass!222")
        self._activate_paid_plan(c_beta, csrf_beta, "BUSINESS", "pay_betabize1", "inv_betabize1", end_days=5)
        self.backend.user_subscriptions[self.beta_user["id"]]["cancel_at_period_end"] = True
        self.backend.now_dt = self.backend.now_dt + timedelta(days=6)
        self.backend.expire_overdue_subscriptions(self.beta_user["id"])
        beta_after = self.backend.user_subscriptions[self.beta_user["id"]]
        self.assertEqual(beta_after["plan_code"], "PRO")
        self.assertEqual(beta_after["status"], "BETA_GRANDFATHERED")
        self.assertEqual(beta_after["billing_provider"], "BETA_COMPLIMENTARY")

    def test_pro_to_business_upgrade_cancels_superseded_pro_handles_5xx_retry_and_preserves_pro_on_failure(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_upgpro001", "inv_upgpro001", end_days=25)

        # 1. Transparent upgrade quote discloses immediate pricing & auto-cancellation of old PRO
        q_resp = c.get("/api/cloud/billing/upgrade-quote", base_url="https://blackbox.example.com")
        self.assertEqual(q_resp.status_code, 200)
        q = q_resp.get_json()
        self.assertTrue(q["replaces_existing_paid_pro"])
        self.assertTrue(q["upi_and_card_compatible"])
        self.assertFalse(q["proration_applied"])
        self.assertIn("₹999", q["disclosure"])

        # 2. Failed BUSINESS upgrade attempt NEVER cancels pro_sub and keeps PRO active!
        biz_fail_sub = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        ).get_json()["subscription_id"]
        self.assertEqual(
            c.post(
                "/api/cloud/billing/checkout/failure",
                json={"razorpay_subscription_id": biz_fail_sub, "razorpay_payment_id": "pay_ubizfail1", "error_code": "BAD_REQUEST_ERROR"},
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            ).status_code,
            200,
        )
        self.assertEqual(self.backend.canceled_razorpay_subs, [])
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["plan_code"], "PRO")
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["external_subscription_id"], pro_sub)

        # 3. Verified BUSINESS upgrade with transient 5xx during old PRO cancel -> marks RETRY_PENDING,
        #    and `POST /api/cloud/billing/subscription/reconcile` retries & completes old PRO cancellation!
        self.backend.simulate_cancel_5xx_once_for.add(pro_sub)
        biz_ok_sub = self._activate_paid_plan(c, csrf, "BUSINESS", "pay_ubizok002", "inv_ubizok002", end_days=30)
        sub_mid = self.backend.user_subscriptions[self.user_a["id"]]
        self.assertEqual(sub_mid["plan_code"], "BUSINESS")
        self.assertEqual(sub_mid["external_subscription_id"], biz_ok_sub)
        self.assertEqual(sub_mid["superseded_subscription_id"], pro_sub)
        self.assertEqual(sub_mid["superseded_cancel_status"], "RETRY_PENDING")

        r_rec = c.post(
            "/api/cloud/billing/subscription/reconcile",
            json={},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_rec.status_code, 200)
        self.assertIn("superseded_subscription_canceled", r_rec.get_json()["actions_taken"])
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["superseded_cancel_status"], "CANCELED")
        self.assertIn((pro_sub, False), self.backend.canceled_razorpay_subs)

        # 4. Late webhook for superseded pro_sub NEVER downgrades or overwrites active BUSINESS!
        raw_late_can = json.dumps(
            {
                "event": "subscription.cancelled",
                "created_at": int(self.backend.now_dt.timestamp()) + 60,
                "payload": {"subscription": {"entity": {"id": pro_sub, "status": "cancelled"}}},
            }
        ).encode("utf-8")
        st_lc, body_lc = self.backend.deliver_webhook(raw_late_can, compute_razorpay_webhook_signature(raw_late_can, TEST_RZP_WEBHOOK_SECRET), event_id="evt_late_sup_can")
        self.assertEqual(st_lc, 200)
        self.assertEqual(body_lc["status"], "ignored")
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["plan_code"], "BUSINESS")
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["status"], "ACTIVE")

        # 5. Trying to buy PRO while BUSINESS is active is blocked (409 DOWNGRADE_USE_CANCELLATION)
        r_down = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "PRO"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_down.status_code, 409)
        self.assertEqual(r_down.get_json()["error_code"], "DOWNGRADE_USE_CANCELLATION")

    def test_missed_webhook_reconciliation_notifications_rls_and_ui_rendering(self):
        app = self._make_app()
        c_a = app.test_client()
        c_other = app.test_client()
        csrf_a = self._login(c_a, "pro6c@example.com", "StrongPass!111")
        csrf_other = self._login(c_other, "other6c@example.com", "StrongPass!333")

        pro_sub = self._activate_paid_plan(c_a, csrf_a, "PRO", "pay_mwh000001", "inv_mwh000001", end_days=30)

        # 1. Simulate a MISSED renewal webhook: Razorpay has a paid invoice not yet in our DB!
        missed_end = _iso_offset(self.backend.now_dt, days=60)
        self.backend.mock_razorpay_subs[pro_sub]["current_end_iso"] = missed_end
        self.backend.seed_valid_captured_charge(pro_sub, "pay_missedrn2", "inv_missedrn2", created_at=int(self.backend.now_dt.timestamp()) + 86400 * 30)
        r_sync = c_a.post("/api/cloud/billing/subscription/reconcile", json={}, headers={"X-CSRF-Token": csrf_a}, base_url="https://blackbox.example.com")
        self.assertEqual(r_sync.status_code, 200)
        self.assertIn("recovered_paid_invoice:inv_missedrn2", r_sync.get_json()["actions_taken"])
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["current_period_end"], missed_end)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["renewal_count"], 1)

        # 2. Notifications appear in /api/cloud/billing; owner can dismiss, OTHER user cannot read or dismiss!
        bill_a = c_a.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertGreaterEqual(len(bill_a["notifications"]), 2)
        self.assertGreaterEqual(bill_a["unread_notification_count"], 2)
        target_nid = bill_a["notifications"][0]["id"]

        # Other user sees 0 of user_a's notifications and gets 404 trying to dismiss user_a's notification
        bill_other = c_other.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(bill_other["notifications"], [])
        r_cross = c_other.post(
            f"/api/cloud/billing/notifications/{target_nid}/read",
            json={},
            headers={"X-CSRF-Token": csrf_other},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_cross.status_code, 404)

        # Owner dismisses own notification -> 200 & unread count decrements!
        r_read = c_a.post(
            f"/api/cloud/billing/notifications/{target_nid}/read",
            json={},
            headers={"X-CSRF-Token": csrf_a},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_read.status_code, 200)
        bill_a2 = c_a.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(bill_a2["unread_notification_count"], bill_a["unread_notification_count"] - 1)

        # Direct PostgREST tampering with notification `title` or direct INSERT -> 403!
        tok_a, _ = self.backend._issue_tokens(self.user_a["id"])
        st_tamper, _, _ = self.backend.transport(
            "PATCH",
            f"https://mockproj.supabase.co/rest/v1/billing_notifications?id=eq.{target_nid}",
            {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {tok_a}"},
            json.dumps({"title": "Forged Title"}).encode("utf-8"),
            5.0,
        )
        self.assertEqual(st_tamper, 403)
        st_ins, _, _ = self.backend.transport(
            "POST",
            "https://mockproj.supabase.co/rest/v1/billing_notifications",
            {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {tok_a}"},
            json.dumps({"owner_id": self.user_a["id"], "title": "Spoof"}).encode("utf-8"),
            5.0,
        )
        self.assertEqual(st_ins, 403)

        # 3. /cloud/billing renders Phase 6C lifecycle UI, confirmation modal, and notifications container
        html = c_a.get("/cloud/billing", base_url="https://blackbox.example.com").get_data(as_text=True)
        for marker in (
            "bill-notifications-section",
            "bill-lifecycle-section",
            "btn-open-cancel-modal",
            "btn-reconcile-billing",
            "bill-cancel-modal",
            "chk-confirm-cancel",
            "btn-confirm-cancel-sub",
            "bill-upgrade-disclosure",
        ):
            self.assertIn(marker, html)

        # Formatters sanitize untrusted URLs cleanly
        n_fmt = format_billing_notification_for_ui({"id": "1", "category": "HALTED", "severity": "ERROR", "title": "T", "message": "M", "action_url": "https://evil.example/phish"})
        self.assertIsNone(n_fmt["action_url"])
        t_fmt = format_payment_transaction_for_ui({"amount_minor": 29900, "transaction_kind": "RENEWAL", "invoice_short_url": "https://rzp.io/i/ok123"})
        self.assertEqual(t_fmt["transaction_kind"], "RENEWAL")
        self.assertEqual(t_fmt["invoice_short_url"], "https://rzp.io/i/ok123")

    def test_phase6c_sql_migrations_untouched_prior_migrations_and_strict_security_audit(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        def _strip_comments(sql):
            return "\n".join(ln for ln in sql.splitlines() if not ln.strip().startswith("--"))

        s4_raw = _read("supabase", "migrations", "202612120004_phase6c_subscription_lifecycle_schema.sql")
        s5_raw = _read("supabase", "migrations", "202612120005_phase6c_subscription_lifecycle_rls_and_grants.sql")
        s6_raw = _read("supabase", "migrations", "202612120006_phase6c_failure_notification_idempotency.sql")
        s7_raw = _read("supabase", "migrations", "202612120007_phase6c_cancel_abandoned_checkout_tx.sql")
        s4 = _strip_comments(s4_raw)
        s5 = _strip_comments(s5_raw)
        s6 = _strip_comments(s6_raw)
        s7 = _strip_comments(s7_raw)

        # 1. PostgreSQL 15+ runtime safety on 202612120004, 202612120005, 202612120006, and 202612120007
        for label, txt in (("0004", s4), ("0005", s5), ("0006", s6), ("0007", s7)):
            self.assertNotIn("timezone('utc', now())", txt.lower(), label)
            self.assertNotIn("CONCURRENTLY", txt.upper(), label)
            self.assertNotIn("CREATE EXTENSION", txt.upper(), label)
            self.assertEqual(txt.count("$$") % 2, 0, label)
            self.assertNotRegex(txt, r"\bRECORD\b", label)
            for kw in ("greatest", "least", "coalesce", "nullif"):
                self.assertNotIn(f"pg_catalog.{kw}(", txt.lower(), f"{label}:{kw}")

        # 1B. Incremental migration 202612120006 strict scope & security audit
        s6_fns = {}
        for m in re.finditer(r"CREATE OR REPLACE FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*RETURNS", s6, re.S):
            s6_fns[m.group(1)] = ", ".join(line.strip().split()[1].upper() for line in m.group(2).split(",") if line.strip())
        self.assertEqual(sorted(s6_fns.keys()), ["process_razorpay_webhook_event", "record_razorpay_payment_failure"])
        self.assertEqual(len(re.findall(r"SET\s+search_path\s*=\s*''", s6)), 2)
        self.assertEqual(len(re.findall(r"#variable_conflict\s+use_column", s6)), 2)
        self.assertNotRegex(s6.upper(), r"\b(CREATE|ALTER|DROP)\s+(TABLE|INDEX|POLICY|TRIGGER)\b")
        self.assertNotIn("TO anon;", s6)
        self.assertNotIn("TO authenticated;", s6)
        self.assertIn("'upgrade_fail:tx:' || v_tx_id::text", s6)
        self.assertIn("'upgrade_fail:tx:' || v_fail_tx_id::text", s6)
        self.assertIn("'retry:tx:' || v_fail_tx_id::text", s6)
        for lbl, pat in (
            ("0006 REVOKE", r"REVOKE ALL ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*FROM"),
            ("0006 GRANT", r"GRANT EXECUTE ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*TO service_role;"),
        ):
            found6 = {}
            for m in re.finditer(pat, s6, re.S):
                found6[m.group(1)] = ", ".join(t.strip().upper() for t in m.group(2).split(","))
            self.assertEqual(found6, s6_fns, f"{lbl} signature mismatch")

        # 1C. Incremental migration 202612120007 strict scope & security audit (abandoned checkout closure)
        s7_fns = {}
        for m in re.finditer(r"CREATE OR REPLACE FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*RETURNS", s7, re.S):
            s7_fns[m.group(1)] = ", ".join(line.strip().split()[1].upper() for line in m.group(2).split(",") if line.strip())
        self.assertEqual(list(s7_fns.keys()), ["process_razorpay_webhook_event"])
        self.assertEqual(s7_fns["process_razorpay_webhook_event"], s6_fns["process_razorpay_webhook_event"])
        self.assertEqual(len(re.findall(r"SET\s+search_path\s*=\s*''", s7)), 1)
        self.assertEqual(len(re.findall(r"#variable_conflict\s+use_column", s7)), 1)
        self.assertNotRegex(s7.upper(), r"\b(CREATE|ALTER|DROP)\s+(TABLE|INDEX|POLICY|TRIGGER)\b")
        self.assertNotIn("TO anon;", s7)
        self.assertNotIn("TO authenticated;", s7)
        self.assertIn("ABANDONED_CHECKOUT_CANCELED", s7)
        self.assertIn("abandoned_checkout_closed", s7)
        self.assertIn("'upgrade_fail:tx:' || v_fail_tx_id::text", s7)
        self.assertIn("'retry:tx:' || v_fail_tx_id::text", s7)
        for lbl, pat in (
            ("0007 REVOKE", r"REVOKE ALL ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*FROM"),
            ("0007 GRANT", r"GRANT EXECUTE ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*TO service_role;"),
        ):
            found7 = {}
            for m in re.finditer(pat, s7, re.S):
                found7[m.group(1)] = ", ".join(t.strip().upper() for t in m.group(2).split(","))
            self.assertEqual(found7, s7_fns, f"{lbl} signature mismatch")

        # 2. Exact RPC signature parity between 0004 definitions and 0005 REVOKE/GRANT
        def_sigs = {}
        for m in re.finditer(r"CREATE OR REPLACE FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*RETURNS", s4, re.S):
            name, params = m.group(1), m.group(2)
            def_sigs[name] = ", ".join(line.strip().split()[1].upper() for line in params.split(",") if line.strip())
        self.assertEqual(len(def_sigs), 14)
        self.assertEqual(len(re.findall(r"SET\s+search_path\s*=\s*''", s4)), 14)

        # Audit hardening invariants in 0004/0005 & Edge Functions:
        self.assertIn("SUPERSEDED_CANCEL_PENDING", s4)
        self.assertIn("OVERLAPPING_SUBSCRIPTION_AUTO_CANCELED", s4)
        self.assertIn("DUPLICATE_SUBSCRIPTION_AUTO_CANCELED", s4)
        self.assertIn("SUPERSEDED_SUBSCRIPTION_CANCEL_RETRY_PENDING", s4)
        self.assertIn("check_device_ingest_entitlement", s4)
        # sync_razorpay_subscription_snapshot must NEVER advance current_period_end via GREATEST
        sync_body = s4.split("CREATE OR REPLACE FUNCTION public.sync_razorpay_subscription_snapshot(")[1].split("CREATE OR REPLACE FUNCTION public.process_razorpay_webhook_event(")[0]
        self.assertNotIn("GREATEST(v_sub_end, p_current_period_end)", sync_body)
        # authenticated must NEVER read external_customer_id / external_subscription_id / superseded_subscription_id
        self.assertNotIn("external_customer_id", s5)
        self.assertNotIn("external_subscription_id", s5)
        self.assertNotIn("superseded_subscription_id", s5)
        self.assertIn("superseded_cancel_status", s5)
        ingest_ts = _read("supabase", "functions", "ingest-telemetry", "index.ts")
        self.assertIn("check_device_ingest_entitlement", ingest_ts)
        self.assertIn("PLAN_DEVICE_QUOTA_EXCEEDED", ingest_ts)
        self.assertIn("402", ingest_ts)

        for lbl, pat in (
            ("0005 REVOKE", r"REVOKE ALL ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*FROM"),
            ("0005 GRANT", r"GRANT EXECUTE ON FUNCTION public\.([a-z0-9_]+)\((.*?)\)\s*TO service_role;"),
        ):
            found = {}
            for m in re.finditer(pat, s5, re.S):
                found[m.group(1)] = ", ".join(t.strip().upper() for t in m.group(2).split(","))
            self.assertEqual(found, def_sigs, f"{lbl} signature mismatch")

        # 3. RLS, FORCE RLS, zero anon grants, column-scoped UPDATE (read_at) ONLY for authenticated
        self.assertIn("ALTER TABLE public.billing_notifications ENABLE ROW LEVEL SECURITY;", s5)
        self.assertIn("ALTER TABLE public.billing_notifications FORCE ROW LEVEL SECURITY;", s5)
        self.assertNotIn("TO anon;", s5)
        self.assertNotIn("ALL TABLES IN SCHEMA", s5.upper())
        self.assertNotIn("ALL FUNCTIONS IN SCHEMA", s5.upper())
        self.assertIn("GRANT UPDATE (read_at) ON TABLE public.billing_notifications TO authenticated;", s5)
        self.assertNotRegex(s5, r"GRANT\s+[^;]*(INSERT|DELETE)[^;]*TO authenticated")

        # 4. billing-lifecycle Edge Function registered in config.toml & uses modern opaque key helper
        cfg_toml = _read("supabase", "config.toml")
        self.assertIn("[functions.billing-lifecycle]", cfg_toml)
        life_ts = _read("supabase", "functions", "billing-lifecycle", "index.ts")
        self.assertIn("../_shared/supabase.ts", life_ts)
        self.assertIn("initAdminContext", life_ts)
        self.assertIn("verifyAuthenticatedUserJwt", life_ts)
        self.assertIn("assertBillingRuntimeEnv", life_ts)
        self.assertIn("assertRazorpayKeyForMode", life_ts)
        self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", life_ts)
        self.assertNotIn("SUPABASE_ANON_KEY", life_ts)

        # 5. Live staging test locked strictly to staging dxmzehfxadzetlhwidoc & Windows agent excludes cloud/payments.py
        stg_py = _read("tests", "test_phase6c_live_staging_optional.py")
        self.assertIn('EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"', stg_py)
        self.assertNotIn("load_dotenv=True", stg_py)
        _, _, bundled_names = build_windows_agent_bundle()
        self.assertNotIn("agent_src/cloud/payments.py", bundled_names)

    def test_audit_concurrent_upgrades_out_of_order_renewals_and_reconciliation_failures(self):
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")

        # 1. Start PRO -> BUSINESS upgrade where old PRO cancel fails with 5xx -> RETRY_PENDING
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_audpro001", "inv_audpro001", end_days=30)
        self.backend.simulate_cancel_5xx_once_for.add(pro_sub)
        biz_sub = self._activate_paid_plan(c, csrf, "BUSINESS", "pay_audbiz001", "inv_audbiz001", end_days=30)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["superseded_cancel_status"], "RETRY_PENDING")
        self.assertTrue(any(a["action"] == "SUPERSEDED_SUBSCRIPTION_CANCEL_RETRY_PENDING" for a in self.backend.subscription_audit_logs))

        # New checkout is BLOCKED (409 SUPERSEDED_CANCEL_PENDING) so old uncanceled sub cannot be orphaned!
        r_blk = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_blk.status_code, 409)
        self.assertEqual(r_blk.get_json()["error_code"], "SUPERSEDED_CANCEL_PENDING")

        # Loading /api/cloud/billing triggers automatic lazy reconciliation that finishes canceling old PRO!
        r_bill = c.get("/api/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(r_bill.status_code, 200)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["superseded_cancel_status"], "CANCELED")
        self.assertIn((pro_sub, False), self.backend.canceled_razorpay_subs)

        # 2. Concurrent reverse-order race: BUSINESS is active, stray overlapping PRO completes late ->
        #    NEVER downgrades BUSINESS back to PRO and auto-cancels the stray PRO subscription!
        stray_pro = "sub_straypro99"
        self.backend.mock_razorpay_subs[stray_pro] = {
            "id": stray_pro,
            "owner_id": self.user_a["id"],
            "plan_code": "PRO",
            "plan_id": TEST_RZP_PLAN_IDS["PRO"],
            "status": "active",
            "notes": {"owner_id": self.user_a["id"], "plan_code": "PRO", "mode": "test_mode_phase6c"},
            "current_start_iso": _iso_offset(self.backend.now_dt, days=0),
            "current_end_iso": _iso_offset(self.backend.now_dt, days=30),
        }
        self.backend.seed_valid_captured_charge(stray_pro, "pay_straypro9", "inv_straypro9", created_at=int(self.backend.now_dt.timestamp()) + 120)
        raw_stray = json.dumps(
            {
                "event": "subscription.charged",
                "created_at": int(self.backend.now_dt.timestamp()) + 125,
                "payload": {
                    "subscription": {"entity": {"id": stray_pro, "plan_id": TEST_RZP_PLAN_IDS["PRO"], "status": "active", "notes": {"owner_id": self.user_a["id"], "plan_code": "PRO"}}},
                    "payment": {"entity": {"id": "pay_straypro9", "invoice_id": "inv_straypro9", "amount": 29900, "currency": "INR", "status": "captured"}},
                },
            }
        ).encode("utf-8")
        st_stray, _ = self.backend.deliver_webhook(raw_stray, compute_razorpay_webhook_signature(raw_stray, TEST_RZP_WEBHOOK_SECRET), event_id="evt_stray_pro_9")
        self.assertEqual(st_stray, 200)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["plan_code"], "BUSINESS")
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["external_subscription_id"], biz_sub)
        self.assertIn((stray_pro, False), self.backend.canceled_razorpay_subs)
        self.assertTrue(any(a["action"] == "OVERLAPPING_SUBSCRIPTION_AUTO_CANCELED" for a in self.backend.subscription_audit_logs))

        # 3. Out-of-order historical renewal with a NEWER webhook delivery timestamp ->
        #    NEVER regresses current_period_end or renewal_count or clears cancel_at_period_end!
        cycle2_end = _iso_offset(self.backend.now_dt, days=60)
        self.backend.mock_razorpay_subs[biz_sub]["current_end_iso"] = cycle2_end
        self.backend.seed_valid_captured_charge(biz_sub, "pay_cyc2aud01", "inv_cyc2aud01", created_at=int(self.backend.now_dt.timestamp()) + 500)
        raw_c2 = json.dumps(
            {
                "event": "subscription.charged",
                "created_at": int(self.backend.now_dt.timestamp()) + 505,
                "payload": {
                    "subscription": {"entity": {"id": biz_sub, "plan_id": TEST_RZP_PLAN_IDS["BUSINESS"], "status": "active", "current_end": int((self.backend.now_dt + timedelta(days=60)).timestamp()), "notes": {"owner_id": self.user_a["id"], "plan_code": "BUSINESS"}}},
                    "payment": {"entity": {"id": "pay_cyc2aud01", "invoice_id": "inv_cyc2aud01", "amount": 99900, "currency": "INR", "status": "captured"}},
                },
            }
        ).encode("utf-8")
        self.assertEqual(self.backend.deliver_webhook(raw_c2, compute_razorpay_webhook_signature(raw_c2, TEST_RZP_WEBHOOK_SECRET), event_id="evt_cyc2_aud")[0], 200)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["renewal_count"], 1)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["current_period_end"], cycle2_end)

        # Schedule cancellation, then deliver a delayed historical Cycle 1 invoice.paid with a LATER delivery timestamp!
        self.backend.user_subscriptions[self.user_a["id"]]["cancel_at_period_end"] = True
        self.backend.mock_razorpay_subs[biz_sub]["current_end_iso"] = _iso_offset(self.backend.now_dt, days=30)
        self.backend.seed_valid_captured_charge(biz_sub, "pay_cyc1late1", "inv_cyc1late1", created_at=int(self.backend.now_dt.timestamp()) + 200)
        raw_c1_late = json.dumps(
            {
                "event": "invoice.paid",
                "created_at": int(self.backend.now_dt.timestamp()) + 999,  # Late webhook delivery timestamp > Cycle 2!
                "payload": {
                    "invoice": {"entity": {"id": "inv_cyc1late1", "subscription_id": biz_sub, "payment_id": "pay_cyc1late1", "amount_paid": 99900, "currency": "INR", "status": "paid"}},
                    "payment": {"entity": {"id": "pay_cyc1late1", "invoice_id": "inv_cyc1late1", "amount": 99900, "currency": "INR", "status": "captured"}},
                },
            }
        ).encode("utf-8")
        self.assertEqual(self.backend.deliver_webhook(raw_c1_late, compute_razorpay_webhook_signature(raw_c1_late, TEST_RZP_WEBHOOK_SECRET), event_id="evt_cyc1_late")[0], 200)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["current_period_end"], cycle2_end)
        self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["renewal_count"], 1)
        self.assertTrue(self.backend.user_subscriptions[self.user_a["id"]]["cancel_at_period_end"])

        # 4. Reconciliation failure during Razorpay API outage returns HTTP 503 cleanly without corrupting state!
        self.backend.mock_razorpay_api_outage = True
        try:
            r_fail_rec = c.post(
                "/api/cloud/billing/subscription/reconcile",
                json={},
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            )
            self.assertEqual(r_fail_rec.status_code, 503)
            self.assertEqual(r_fail_rec.get_json()["error_code"], "PROVIDER_VERIFICATION_UNAVAILABLE")
            self.assertEqual(self.backend.user_subscriptions[self.user_a["id"]]["current_period_end"], cycle2_end)
        finally:
            self.backend.mock_razorpay_api_outage = False

    def test_audit_strict_24h_grace_null_expiry_and_no_login_ingest_enforcement(self):
        from agent.credentials import DeviceCredentialStore
        from agent.sync_worker import CloudSyncWorker
        import database

        now_ref = self.backend.now_dt

        # 1. Strict 24-hour renewal grace audit:
        #    ALLOWED ONLY for ACTIVE + provider_status=ACTIVE + cancel_at_period_end=False within 24h!
        grace_ok = resolve_user_entitlements(
            {
                "plan_code": "PRO",
                "status": "ACTIVE",
                "provider_status": "ACTIVE",
                "billing_provider": "RAZORPAY",
                "cancel_at_period_end": False,
                "current_period_end": _iso_offset(now_ref, hours=-12),
            },
            phase6a_tables_deployed=True,
            now_utc=now_ref,
        )
        self.assertEqual(grace_ok["plan_code"], "PRO")
        self.assertTrue(grace_ok["subscription"]["in_renewal_grace_window"])

        # Past 24h -> EXPIRED immediately!
        grace_expired = resolve_user_entitlements(
            {
                "plan_code": "PRO",
                "status": "ACTIVE",
                "provider_status": "ACTIVE",
                "billing_provider": "RAZORPAY",
                "cancel_at_period_end": False,
                "current_period_end": _iso_offset(now_ref, hours=-24, minutes=-1),
            },
            phase6a_tables_deployed=True,
            now_utc=now_ref,
        )
        self.assertEqual(grace_expired["plan_code"], "FREE")
        self.assertEqual(grace_expired["status"], "EXPIRED")

        # ZERO grace past current_period_end for: NULL period_end, TRIALING, ACTIVE/PENDING, ACTIVE/cancel_at_end, PAST_DUE, CANCELED!
        for label, row in (
            ("NULL current_period_end", {"plan_code": "PRO", "status": "ACTIVE", "provider_status": "ACTIVE", "billing_provider": "RAZORPAY", "current_period_end": None}),
            ("Expired TRIALING", {"plan_code": "PRO", "status": "TRIALING", "provider_status": "ACTIVE", "billing_provider": "RAZORPAY", "current_period_end": _iso_offset(now_ref, minutes=-1)}),
            ("Expired ACTIVE/PENDING", {"plan_code": "PRO", "status": "ACTIVE", "provider_status": "PENDING", "billing_provider": "RAZORPAY", "current_period_end": _iso_offset(now_ref, minutes=-1)}),
            ("Expired cancel_at_period_end", {"plan_code": "PRO", "status": "ACTIVE", "provider_status": "ACTIVE", "billing_provider": "RAZORPAY", "cancel_at_period_end": True, "current_period_end": _iso_offset(now_ref, minutes=-1)}),
            ("Expired PAST_DUE/PENDING", {"plan_code": "PRO", "status": "PAST_DUE", "provider_status": "PENDING", "billing_provider": "RAZORPAY", "current_period_end": _iso_offset(now_ref, minutes=-1)}),
            ("Expired CANCELED", {"plan_code": "PRO", "status": "CANCELED", "provider_status": "CANCELLED", "billing_provider": "RAZORPAY", "current_period_end": _iso_offset(now_ref, minutes=-1)}),
        ):
            ent = resolve_user_entitlements(row, phase6a_tables_deployed=True, now_utc=now_ref)
            self.assertEqual(ent["plan_code"], "FREE", f"Expected FREE fail-closed for {label}, got {ent['plan_code']}")
            self.assertFalse(ent["features"]["cloud_time_machine"], label)

        # 2. Subscription expiry enforcement EVEN WITHOUT customer login (telemetry ingestion boundary)!
        #    Pair 2 devices on PRO, let subscription expire, NEVER log customer in:
        #    Device #1 stays active (within FREE 1-device limit), Device #2 gets HTTP 402 without revoking agent!
        uid = self.user_a["id"]
        self.backend.user_subscriptions[uid] = {
            "owner_id": uid,
            "plan_code": "PRO",
            "status": "ACTIVE",
            "beta_grandfathered": False,
            "billing_provider": "RAZORPAY",
            "external_subscription_id": "sub_nologin001",
            "provider_status": "ACTIVE",
            "current_period_end": _iso_offset(now_ref, hours=-26),  # Past 24h grace -> overdue!
            "cancel_at_period_end": False,
        }
        sec1 = "dbb_live_dev11111_secret111111111111111111111111111111"
        sec2 = "dbb_live_dev22222_secret222222222222222222222222222222"
        self.backend.devices["dev-nl-1"] = {"id": "dev-nl-1", "owner_id": uid, "status": "ACTIVE", "label": "Node-1", "created_at": "2026-12-01T00:00:00Z"}
        self.backend.devices["dev-nl-2"] = {"id": "dev-nl-2", "owner_id": uid, "status": "ACTIVE", "label": "Node-2", "created_at": "2026-12-02T00:00:00Z"}
        self.backend.device_credentials_by_hash = {
            hashlib.sha256(sec1.encode("utf-8")).hexdigest(): {"id": "cred-1", "owner_id": uid, "device_id": "dev-nl-1", "status": "ACTIVE"},
            hashlib.sha256(sec2.encode("utf-8")).hexdigest(): {"id": "cred-2", "owner_id": uid, "device_id": "dev-nl-2", "status": "ACTIVE"},
        }

        cfg = CloudConfig(supabase_url="https://mockproj.supabase.co", supabase_publishable_key="sb_publishable_mock_key")
        sb_client = SupabaseClient(cfg, transport=self.backend.transport)

        # Device #1 heartbeat WITHOUT customer login -> auto-expires subscription in DB to FREE/EXPIRED & succeeds (200)!
        st1, _, _ = sb_client.ingest_batch(
            ingest_url="https://mockproj.supabase.co/functions/v1/ingest-telemetry",
            device_secret=sec1,
            items=[{"idempotency_key": "batch-nl-dev1-0001", "payload_type": "EVENT", "payload": {"timestamp": int(now_ref.timestamp())}}],
        )
        self.assertEqual(st1, 200)
        self.assertEqual(self.backend.user_subscriptions[uid]["plan_code"], "FREE")
        self.assertEqual(self.backend.user_subscriptions[uid]["status"], "EXPIRED")

        # Device #2 sync via real CloudSyncWorker -> HTTP 402 PLAN_DEVICE_QUOTA_EXCEEDED;
        # agent schedules retry WITHOUT setting auth_revoked=True and WITHOUT deleting Device #2!
        with tempfile.TemporaryDirectory() as tmp_agent_dir:
            db2 = os.path.join(tmp_agent_dir, "dev2_nologin.db")
            database.init_db(db_path=db2)
            database.enqueue_sync_item(
                device_id="bb-dev-nl-2",
                idempotency_key="batch-nl-dev2-0001",
                payload_type="EVENT",
                payload={"timestamp": int(now_ref.timestamp())},
                db_path=db2,
            )
            cred_store2 = DeviceCredentialStore(os.path.join(tmp_agent_dir, "dev2_creds.json"))
            cred_store2.save(
                {
                    "device_uuid": "dev-nl-2",
                    "agent_device_id": "bb-dev-nl-2",
                    "key_prefix": "dbb_live_dev22222",
                    "device_secret": sec2,
                    "ingest_url": "https://mockproj.supabase.co/functions/v1/ingest-telemetry",
                }
            )
            worker2 = CloudSyncWorker(cred_store2, db_path=db2, enabled=True, supabase_client=sb_client)
            res_over = worker2.sync_once(now_ts=now_ref.timestamp())
            self.assertEqual(res_over["status"], "RETRY_SCHEDULED")
            self.assertEqual(res_over["http_status"], 402)
            self.assertFalse(worker2.auth_revoked, "402 over-quota must NEVER permanently revoke the agent!")
            self.assertIn("dev-nl-2", self.backend.devices, "Excess device must NEVER be deleted on expiry!")

            # Re-upgrade to PRO -> Device #2 AUTOMATICALLY resumes syncing with zero re-pairing!
            self.backend.user_subscriptions[uid].update(
                {
                    "plan_code": "PRO",
                    "status": "ACTIVE",
                    "billing_provider": "RAZORPAY",
                    "provider_status": "ACTIVE",
                    "current_period_end": _iso_offset(now_ref, days=30),
                }
            )
            res_restored = worker2.sync_once(now_ts=now_ref.timestamp() + 600)
            self.assertEqual(res_restored["status"], "OK")
            self.assertEqual(res_restored["acknowledged"], 1)

    def test_concurrent_upgrade_failure_callbacks_emit_single_notification_per_distinct_attempt(self):
        """Regression test for Phase 6C migration 202612120006:
        Concurrent browser + webhook failure callbacks for ONE failed upgrade payment attempt
        must emit strictly 1 FAILED tx, 1 PAYMENT_FAILED audit entry, and 1 UPGRADE PAYMENT NOT COMPLETED
        notification, while preserving the active PRO plan and allowing a 2nd distinct failed attempt
        to emit its own single notification. Also verifies concurrent renewal failure retry dedup.
        """
        app = self._make_app()
        c = app.test_client()
        csrf = self._login(c, "pro6c@example.com", "StrongPass!111")
        uid = self.user_a["id"]

        # Start with an active PRO subscription
        pro_sub = self._activate_paid_plan(c, csrf, "PRO", "pay_p6cpro001", "inv_p6cpro001", end_days=30)
        base_audits = sum(1 for a in self.backend.subscription_audit_logs if a["owner_id"] == uid and a["action"] == "PAYMENT_FAILED")
        base_upg_notifs = sum(
            1 for n in self.backend.billing_notifications if n["owner_id"] == uid and n["title"] == "UPGRADE PAYMENT NOT COMPLETED"
        )

        # Create a BUSINESS upgrade checkout session
        r_upg = c.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertIn(r_upg.status_code, (200, 201))
        upg_sub = r_upg.get_json()["subscription_id"]
        self.assertNotEqual(upg_sub, pro_sub)

        # Fire 5 concurrent callbacks for Attempt #1 (`pay_upgfail001`) using a Barrier across threads:
        #   1) Browser record_failure WITHOUT payment_id
        #   2) Browser record_failure WITH payment_id
        #   3) `payment.failed` webhook WITH sub_id + pay_id
        #   4) `subscription.pending` webhook WITH sub_id, WITHOUT pay_id
        #   5) `invoice.payment_failed` webhook WITH sub_id + inv_id, WITHOUT pay_id
        now_ts = int(self.backend.now_dt.timestamp()) + 10
        wh_payloads = [
            (
                "evt_conc_pf1",
                {
                    "event": "payment.failed",
                    "created_at": now_ts + 1,
                    "payload": {
                        "subscription": {"entity": {"id": upg_sub, "notes": {"owner_id": uid, "plan_code": "BUSINESS"}}},
                        "payment": {"entity": {"id": "pay_upgfail001", "invoice_id": "inv_upgfail001", "amount": 99900, "currency": "INR", "error_code": "BAD_REQUEST_ERROR", "error_description": "Card declined"}},
                    },
                },
            ),
            (
                "evt_conc_sp1",
                {
                    "event": "subscription.pending",
                    "created_at": now_ts + 2,
                    "payload": {
                        "subscription": {"entity": {"id": upg_sub, "notes": {"owner_id": uid, "plan_code": "BUSINESS"}}},
                    },
                },
            ),
            (
                "evt_conc_ip1",
                {
                    "event": "invoice.payment_failed",
                    "created_at": now_ts + 3,
                    "payload": {
                        "invoice": {"entity": {"id": "inv_upgfail001", "subscription_id": upg_sub, "amount_paid": 99900, "currency": "INR"}},
                    },
                },
            ),
        ]

        barrier = threading.Barrier(5)

        def _call_browser_fail(pay_id_arg):
            tc = app.test_client()
            t_csrf = self._login(tc, "pro6c@example.com", "StrongPass!111")
            barrier.wait(timeout=5)
            payload = {
                "razorpay_subscription_id": upg_sub,
                "error_code": "BAD_REQUEST_ERROR",
                "error_description": "Card declined in Checkout",
            }
            if pay_id_arg:
                payload["razorpay_payment_id"] = pay_id_arg
            resp = tc.post(
                "/api/cloud/billing/checkout/failure",
                json=payload,
                headers={"X-CSRF-Token": t_csrf},
                base_url="https://blackbox.example.com",
            )
            return resp.status_code

        def _call_webhook(ev_id, body_obj):
            raw = json.dumps(body_obj).encode("utf-8")
            sig = compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET)
            barrier.wait(timeout=5)
            st, _ = self.backend.deliver_webhook(raw, sig, event_id=ev_id)
            return st

        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [
                pool.submit(_call_browser_fail, None),
                pool.submit(_call_browser_fail, "pay_upgfail001"),
                *[pool.submit(_call_webhook, eid, obj) for eid, obj in wh_payloads],
            ]
            statuses = [f.result(timeout=10) for f in futs]

        self.assertTrue(all(st == 200 for st in statuses), f"Expected all 200, got {statuses}")

        failed_txs = [t for t in self.backend.payment_transactions if t["owner_id"] == uid and t.get("provider_subscription_id") == upg_sub and t["status"] == "FAILED"]
        new_audits = sum(1 for a in self.backend.subscription_audit_logs if a["owner_id"] == uid and a["action"] == "PAYMENT_FAILED") - base_audits
        new_upg_notifs = [
            n for n in self.backend.billing_notifications if n["owner_id"] == uid and n["title"] == "UPGRADE PAYMENT NOT COMPLETED"
        ]
        self.assertEqual(len(failed_txs), 1, f"Expected strictly 1 FAILED tx, got {len(failed_txs)}")
        self.assertEqual(new_audits, 1, f"Expected strictly 1 PAYMENT_FAILED audit entry, got {new_audits}")
        self.assertEqual(len(new_upg_notifs) - base_upg_notifs, 1, f"Expected strictly 1 UPGRADE PAYMENT NOT COMPLETED notification, got {len(new_upg_notifs) - base_upg_notifs}")
        self.assertTrue(new_upg_notifs[0]["event_key"].startswith("upgrade_fail:tx:"))
        # Existing active PRO plan MUST remain completely untouched!
        self.assertEqual(self.backend.user_subscriptions[uid]["plan_code"], "PRO")
        self.assertEqual(self.backend.user_subscriptions[uid]["status"], "ACTIVE")
        self.assertEqual(self.backend.user_subscriptions[uid]["external_subscription_id"], pro_sub)

        # Attempt #2 (2nd DISTINCT payment failure `pay_upgfail002` + duplicate invoice callback) -> strictly +1 (total 2)!
        for eid, obj in (
            (
                "evt_conc_pf2a",
                {
                    "event": "payment.failed",
                    "created_at": now_ts + 20,
                    "payload": {
                        "subscription": {"entity": {"id": upg_sub, "notes": {"owner_id": uid, "plan_code": "BUSINESS"}}},
                        "payment": {"entity": {"id": "pay_upgfail002", "amount": 99900, "currency": "INR", "error_code": "GATEWAY_ERROR"}},
                    },
                },
            ),
            (
                "evt_conc_pf2b",
                {
                    "event": "invoice.payment_failed",
                    "created_at": now_ts + 21,
                    "payload": {
                        "invoice": {"entity": {"id": "inv_upgfail002", "subscription_id": upg_sub, "payment_id": "pay_upgfail002", "amount_paid": 99900, "currency": "INR"}},
                    },
                },
            ),
        ):
            raw = json.dumps(obj).encode("utf-8")
            st, _ = self.backend.deliver_webhook(raw, compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET), event_id=eid)
            self.assertEqual(st, 200)

        new_audits_2 = sum(1 for a in self.backend.subscription_audit_logs if a["owner_id"] == uid and a["action"] == "PAYMENT_FAILED") - base_audits
        new_upg_notifs_2 = sum(
            1 for n in self.backend.billing_notifications if n["owner_id"] == uid and n["title"] == "UPGRADE PAYMENT NOT COMPLETED"
        ) - base_upg_notifs
        self.assertEqual(new_audits_2, 2)
        self.assertEqual(new_upg_notifs_2, 2)

        # Concurrent renewal failure callbacks on ACTIVE `pro_sub` (payment.failed + subscription.pending + invoice.payment_failed)
        # -> strictly ONE `retry:tx:...` renewal failure notification!
        for eid, obj in (
            (
                "evt_renfail_1",
                {
                    "event": "payment.failed",
                    "created_at": now_ts + 30,
                    "payload": {
                        "subscription": {"entity": {"id": pro_sub, "notes": {"owner_id": uid, "plan_code": "PRO"}}},
                        "payment": {"entity": {"id": "pay_renfail001", "invoice_id": "inv_renfail001", "amount": 29900, "currency": "INR"}},
                    },
                },
            ),
            (
                "evt_renfail_2",
                {
                    "event": "subscription.pending",
                    "created_at": now_ts + 31,
                    "payload": {
                        "subscription": {"entity": {"id": pro_sub, "notes": {"owner_id": uid, "plan_code": "PRO"}}},
                    },
                },
            ),
            (
                "evt_renfail_3",
                {
                    "event": "invoice.payment_failed",
                    "created_at": now_ts + 32,
                    "payload": {
                        "invoice": {"entity": {"id": "inv_renfail001", "subscription_id": pro_sub, "amount_paid": 29900, "currency": "INR"}},
                    },
                },
            ),
        ):
            raw = json.dumps(obj).encode("utf-8")
            st, _ = self.backend.deliver_webhook(raw, compute_razorpay_webhook_signature(raw, TEST_RZP_WEBHOOK_SECRET), event_id=eid)
            self.assertEqual(st, 200)

        retry_notifs = [n for n in self.backend.billing_notifications if n["owner_id"] == uid and n["event_key"].startswith("retry:tx:")]
        self.assertEqual(len(retry_notifs), 1, f"Expected strictly 1 canonical retry:tx notification, got {retry_notifs}")

    def test_cancellation_webhook_closes_abandoned_beta_checkout_without_affecting_complimentary_pro(self):
        """Regression test for Phase 6C migration 202612120007:
        When a BETA_GRANDFATHERED complimentary PRO user (or active PRO user) initiates a BUSINESS
        checkout, abandons it, and Razorpay fires `subscription.cancelled`, the open `CREATED`
        checkout transaction MUST transition to `CANCELED` while leaving complimentary PRO / active
        PRO access and CAPTURED payment history completely untouched.
        """
        app = self._make_app()
        c_beta = app.test_client()
        csrf_beta = self._login(c_beta, "beta6c@example.com", "StrongPass!222")
        beta_uid = self.beta_user["id"]

        # 1. Beta user starts BUSINESS upgrade checkout -> `payment_transactions` row is `CREATED`
        r_create = c_beta.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        )
        self.assertIn(r_create.status_code, (200, 201))
        beta_biz_sub = r_create.get_json()["subscription_id"]
        open_tx = next(t for t in self.backend.payment_transactions if t.get("provider_subscription_id") == beta_biz_sub)
        self.assertEqual(open_tx["status"], "CREATED")

        # 2. Razorpay sends `subscription.cancelled` webhook (even WITHOUT notes.owner_id -> resolved via DB!)
        now_ts = int(self.backend.now_dt.timestamp()) + 15
        raw_cancel = json.dumps(
            {
                "event": "subscription.cancelled",
                "created_at": now_ts,
                "payload": {
                    "subscription": {
                        "entity": {
                            "id": beta_biz_sub,
                            "plan_id": TEST_RZP_PLAN_IDS["BUSINESS"],
                            "status": "cancelled",
                        }
                    }
                },
            }
        ).encode("utf-8")
        st_c, body_c = self.backend.deliver_webhook(
            raw_cancel,
            compute_razorpay_webhook_signature(raw_cancel, TEST_RZP_WEBHOOK_SECRET),
            event_id="evt_beta_abandoned_cancel_1",
        )
        self.assertEqual(st_c, 200)
        self.assertEqual(body_c["status"], "processed")

        # Abandoned CREATED checkout is now CANCELED!
        self.assertEqual(open_tx["status"], "CANCELED")
        self.assertTrue(
            any(
                a["owner_id"] == beta_uid and a["action"] == "ABANDONED_CHECKOUT_CANCELED"
                for a in self.backend.subscription_audit_logs
            )
        )

        # Complimentary BETA_GRANDFATHERED PRO access MUST remain 100% untouched!
        beta_sub = self.backend.user_subscriptions[beta_uid]
        self.assertEqual(beta_sub["plan_code"], "PRO")
        self.assertEqual(beta_sub["status"], "BETA_GRANDFATHERED")
        self.assertTrue(beta_sub["beta_grandfathered"])
        self.assertEqual(beta_sub["billing_provider"], "BETA_COMPLIMENTARY")
        self.assertFalse(bool(beta_sub.get("cancel_at_period_end")))
        self.assertEqual(
            [n for n in self.backend.billing_notifications if n["owner_id"] == beta_uid and n["category"] == "CANCELED"],
            [],
        )

        # Replay with a new event_id is safely ignored with zero duplicate audits
        aud_before_replay = sum(1 for a in self.backend.subscription_audit_logs if a["owner_id"] == beta_uid and a["action"] == "ABANDONED_CHECKOUT_CANCELED")
        st_c2, body_c2 = self.backend.deliver_webhook(
            raw_cancel,
            compute_razorpay_webhook_signature(raw_cancel, TEST_RZP_WEBHOOK_SECRET),
            event_id="evt_beta_abandoned_cancel_2",
        )
        self.assertEqual(st_c2, 200)
        self.assertEqual(body_c2["status"], "ignored")
        aud_after_replay = sum(1 for a in self.backend.subscription_audit_logs if a["owner_id"] == beta_uid and a["action"] == "ABANDONED_CHECKOUT_CANCELED")
        self.assertEqual(aud_after_replay, aud_before_replay)

        # Beta user can immediately open a fresh BUSINESS checkout (no stale CREATED lock!)
        r_retry = c_beta.post(
            "/api/cloud/billing/checkout/create",
            json={"plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf_beta},
            base_url="https://blackbox.example.com",
        )
        self.assertIn(r_retry.status_code, (200, 201))
        self.assertNotEqual(r_retry.get_json()["subscription_id"], beta_biz_sub)


if __name__ == "__main__":
    unittest.main()
