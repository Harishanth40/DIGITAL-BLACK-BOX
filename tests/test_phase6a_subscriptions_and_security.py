"""
Phase 6A Automated Tests: Subscription Architecture, Configurable Plans,
Pricing & Mock Billing UI, Server-Side Feature & Quota Enforcement, Concurrent
Enrollment Serialization, Non-Destructive Downgrades, Subscription Tampering &
Cross-Account Isolation, SQL/RLS Security Audit, & PowerShell Env Isolation.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import uuid
import zipfile

import app as app_module
from cloud.config import CloudConfig
from cloud.security import SlidingWindowRateLimiter, build_windows_agent_bundle
from cloud.subscriptions import (
    DEFAULT_PLANS,
    build_plan_change_preview,
    estimate_plan_storage_and_capacity,
    load_plan_catalog,
    resolve_user_entitlements,
)
from cloud.supabase_client import SupabaseClient

from tests.test_phase4_reconstruction_and_reports import MockPhase4SupabaseBackend

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STRONG_TEST_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if m:
        return m.group(1)
    m2 = re.search(r'data-csrf="([^"]+)"', html_text)
    return m2.group(1) if m2 else ""


class MockPhase6ASupabaseBackend(MockPhase4SupabaseBackend):
    """
    Extends the multi-tenant Phase 4 mock with Phase 6A subscription tables,
    read-only authenticated RLS enforcement, per-owner concurrent pairing lock,
    and quota checks mirroring the Phase 6A SQL migrations and Edge Functions.
    """

    def __init__(self):
        super().__init__()
        self.pairing_codes = {}  # code_hash -> row
        self.telemetry_batches = []
        self.user_subscriptions = {}  # owner_id -> row
        self.entitlement_overrides = {}  # owner_id -> row
        self.subscription_audit_logs = []  # list of rows
        self._owner_pair_locks = {}
        self._lock_guard = threading.Lock()
        self.last_enforced_retention = None
        self.fail_subscription_status = None  # Optional HTTP status to simulate DB/lookup failure

    def seed_user(self, email, password, confirmed=True, display_name="Operator"):
        user = super().seed_user(email, password, display_name=display_name)
        if not confirmed:
            user["email_confirmed_at"] = None
        return user

    def _issue_tokens(self, uid: str):
        acc = f"jwt-{uuid.uuid4().hex}"
        ref = f"ref-{uuid.uuid4().hex}"
        self.tokens[acc] = uid
        return acc, ref

    def _json_resp(self, status, data, headers=None):
        return self._resp(status, data, headers=headers)

    def _get_owner_lock(self, owner_id: str) -> threading.Lock:
        with self._lock_guard:
            return self._owner_pair_locks.setdefault(owner_id, threading.Lock())

    def set_subscription(
        self,
        owner_id: str,
        plan_code: str,
        status: str = "ACTIVE",
        beta_grandfathered: bool = False,
        billing_provider: str = "NONE",
    ):
        prev = self.user_subscriptions.get(owner_id)
        now_iso = "2026-12-10T12:00:00Z"
        row = {
            "owner_id": owner_id,
            "plan_code": plan_code,
            "status": status,
            "beta_grandfathered": bool(beta_grandfathered),
            "billing_provider": billing_provider,
            "current_period_start": now_iso,
            "current_period_end": None,
            "cancel_at_period_end": False,
            "downgrade_target_plan_code": None,
            "created_at": prev["created_at"] if prev else now_iso,
            "updated_at": now_iso,
        }
        self.user_subscriptions[owner_id] = row
        self.subscription_audit_logs.append(
            {
                "id": str(uuid.uuid4()),
                "owner_id": owner_id,
                "actor_type": "ADMIN",
                "action": "SUBSCRIPTION_UPDATED" if prev else "SUBSCRIPTION_CREATED",
                "previous_plan_code": prev["plan_code"] if prev else None,
                "new_plan_code": plan_code,
                "previous_status": prev["status"] if prev else None,
                "new_status": status,
                "created_at": now_iso,
            }
        )
        return row

    def _effective_max_devices(self, owner_id: str) -> int:
        sub = self.user_subscriptions.get(owner_id)
        ovr = self.entitlement_overrides.get(owner_id)
        ent = resolve_user_entitlements(
            subscription_row=sub,
            active_device_count=sum(
                1 for d in self.devices.values() if d["owner_id"] == owner_id and d["status"] == "ACTIVE"
            ),
            override_row=ovr,
            enforcement_mode="enforce",
        )
        return int(ent["limits"]["max_active_devices"])

    def atomic_pair_with_code(self, raw_code: str, agent_device_id: str, label: str = "Workstation"):
        """Simulates `pair-device` + `atomic_pair_device` WITH per-owner FOR UPDATE lock."""
        norm = raw_code.replace("-", "").strip().upper()
        code_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
        pc = self.pairing_codes.get(code_hash)
        if not pc or pc.get("used_at") or pc.get("revoked_at"):
            return 401, {"error": "Invalid or expired pairing code."}

        owner_id = pc["owner_id"]
        with self._get_owner_lock(owner_id):
            if pc.get("used_at"):
                return 401, {"error": "Pairing code already used."}
            pc["used_at"] = "2026-12-10T12:05:00Z"

            # Check existing active device
            existing = next(
                (
                    d
                    for d in self.devices.values()
                    if d["owner_id"] == owner_id and d["agent_device_id"] == agent_device_id
                ),
                None,
            )
            if existing is None and not pc.get("target_device_id"):
                active_cnt = sum(
                    1
                    for d in self.devices.values()
                    if d["owner_id"] == owner_id and d["status"] == "ACTIVE"
                )
                max_allowed = self._effective_max_devices(owner_id)
                if active_cnt >= max_allowed:
                    return 403, {
                        "error": "Active device limit reached for your subscription plan.",
                        "error_code": "DEVICE_QUOTA_EXCEEDED",
                    }
                dev_uuid = str(uuid.uuid4())
                self.devices[dev_uuid] = {
                    "id": dev_uuid,
                    "owner_id": owner_id,
                    "agent_device_id": agent_device_id,
                    "label": label,
                    "hostname_hash": "a" * 16,
                    "os_family": "Windows",
                    "os_release": "11",
                    "architecture": "AMD64",
                    "cpu_count": 8,
                    "status": "ACTIVE",
                    "last_seen_at": "2026-12-10T12:05:00Z",
                    "revoked_at": None,
                    "created_at": "2026-12-10T12:05:00Z",
                    "updated_at": "2026-12-10T12:05:00Z",
                }
                return 201, {"device_uuid": dev_uuid, "agent_device_id": agent_device_id}
            return 201, {"device_uuid": (existing or {})["id"], "agent_device_id": agent_device_id}

    def transport(self, method, url, headers, body_bytes, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}

        # Phase 6A PostgREST tables (strictly read-only for authenticated; 403 on write!)
        if path == "/rest/v1/subscription_plans":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method != "GET":
                return self._json_resp(403, {"error": "permission denied for table subscription_plans"})
            rows = [
                {
                    "plan_code": p.plan_code,
                    "display_name": p.display_name,
                    "tagline": p.tagline,
                    "currency_code": p.currency_code,
                    "price_monthly_minor": p.price_monthly_minor,
                    "max_active_devices": p.max_active_devices,
                    "telemetry_retention_days": p.telemetry_retention_days,
                    "incident_retention_days": p.incident_retention_days,
                    "max_incidents_per_device": p.max_incidents_per_device,
                    "cloud_time_machine_enabled": p.cloud_time_machine_enabled,
                    "forensic_pdf_export_enabled": p.forensic_pdf_export_enabled,
                    "forensic_json_export_enabled": p.forensic_json_export_enabled,
                    "fleet_analytics_enabled": p.fleet_analytics_enabled,
                    "is_active": True,
                    "is_publicly_selectable": not p.coming_soon_in_beta,
                    "sort_order": p.sort_order,
                }
                for p in DEFAULT_PLANS.values()
            ]
            return self._json_resp(200, rows)

        if path == "/rest/v1/user_subscriptions":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method != "GET":
                return self._json_resp(403, {"error": "permission denied for table user_subscriptions"})
            if self.fail_subscription_status is not None:
                return self._json_resp(
                    self.fail_subscription_status,
                    {"message": "Simulated subscription lookup failure"},
                )
            row = self.user_subscriptions.get(uid)
            # RLS strictly scopes to auth.uid() even if query requests another owner_id
            req_owner = (qs.get("owner_id") or [""])[0]
            if req_owner.startswith("eq.") and req_owner[3:] != uid:
                return self._json_resp(200, [])
            return self._json_resp(200, [row] if row else [])

        if path == "/rest/v1/subscription_entitlement_overrides":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method != "GET":
                return self._json_resp(403, {"error": "permission denied for table subscription_entitlement_overrides"})
            row = self.entitlement_overrides.get(uid)
            return self._json_resp(200, [row] if row else [])

        if path == "/rest/v1/subscription_audit_logs":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            if method != "GET":
                return self._json_resp(403, {"error": "permission denied for table subscription_audit_logs"})
            rows = [r for r in self.subscription_audit_logs if r["owner_id"] == uid]
            return self._json_resp(200, rows)

        if path == "/rest/v1/profiles":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            prof = self.profiles.get(uid)
            if method == "GET":
                return self._json_resp(200, [prof] if prof else [])
            if method == "PATCH" and prof:
                for k in ("display_name", "retention_days"):
                    if k in body:
                        prof[k] = body[k]
                return self._json_resp(200, [prof])

        if path == "/rest/v1/telemetry_batches":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            rows = [r for r in self.telemetry_batches if r.get("owner_id") == uid]
            return self._json_resp(200, rows, {"content-range": f"0-{max(0, len(rows) - 1)}/{len(rows)}"})

        if path == "/functions/v1/device-manage" and method == "POST":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Unauthorized"})
            action = body.get("action")
            if action == "create_pairing_code":
                raw_code = f"{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
                norm = raw_code.replace("-", "")
                code_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
                target_dev = body.get("target_device_id")
                if not target_dev:
                    active_cnt = sum(
                        1 for d in self.devices.values() if d["owner_id"] == uid and d["status"] == "ACTIVE"
                    )
                    if active_cnt >= self._effective_max_devices(uid):
                        return self._json_resp(
                            403,
                            {
                                "error": "Active device limit reached for your subscription plan.",
                                "error_code": "DEVICE_QUOTA_EXCEEDED",
                            },
                        )
                self.pairing_codes[code_hash] = {
                    "id": str(uuid.uuid4()),
                    "owner_id": uid,
                    "target_device_id": target_dev,
                    "code_hash": code_hash,
                    "label": body.get("label") or "Workstation",
                    "used_at": None,
                    "revoked_at": None,
                }
                return self._json_resp(
                    201,
                    {
                        "pairing_code": raw_code,
                        "expires_at": "2026-12-10T12:15:00Z",
                        "ttl_minutes": int(body.get("ttl_minutes") or 10),
                        "label": body.get("label") or "Workstation",
                        "target_device_id": target_dev,
                    },
                )
            if action == "enforce_retention":
                self.last_enforced_retention = {
                    "retention_days": body.get("retention_days"),
                    "incident_retention_days": body.get("incident_retention_days"),
                }
                return self._json_resp(
                    200,
                    {
                        "retention_days": body.get("retention_days"),
                        "incident_retention_days": body.get("incident_retention_days"),
                        "deleted_telemetry_batches": 0,
                        "deleted_incidents": 0,
                    },
                )

        return super().transport(method, url, headers, body_bytes, timeout)


class TestPhase6ASubscriptionsAndSecurity(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.backend = MockPhase6ASupabaseBackend()
        self.free_user = self.backend.seed_user("free@example.com", "StrongPass!111", confirmed=True, display_name="Free Op")
        self.pro_user = self.backend.seed_user("pro@example.com", "StrongPass!222", confirmed=True, display_name="Pro Op")
        self.biz_user = self.backend.seed_user("biz@example.com", "StrongPass!333", confirmed=True, display_name="Biz Op")
        self.beta_user = self.backend.seed_user("beta@example.com", "StrongPass!444", confirmed=True, display_name="Beta Op")

        self.backend.set_subscription(self.free_user["id"], "FREE", "ACTIVE", beta_grandfathered=False)
        self.backend.set_subscription(self.pro_user["id"], "PRO", "ACTIVE", beta_grandfathered=False)
        self.backend.set_subscription(self.biz_user["id"], "BUSINESS", "ACTIVE", beta_grandfathered=False)
        self.backend.set_subscription(
            self.beta_user["id"], "PRO", "BETA_GRANDFATHERED", beta_grandfathered=True, billing_provider="BETA_COMPLIMENTARY"
        )

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_app(self, enforcement_mode: str = "enforce"):
        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode=enforcement_mode,
        )
        client = SupabaseClient(config=cfg, transport=self.backend.transport)
        return app_module.create_app(
            cloud_client=client,
            app_mode="cloud_public",
            secret_key=STRONG_TEST_SECRET,
            rate_limiter=SlidingWindowRateLimiter(enabled=False),
        )

    def _login(self, client, email: str, password: str):
        page = client.get("/auth/login", base_url="https://blackbox.example.com")
        csrf = _extract_csrf(page.get_data(as_text=True))
        res = client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": email, "password": password},
            base_url="https://blackbox.example.com",
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        cloud_html = client.get("/cloud", base_url="https://blackbox.example.com").get_data(as_text=True)
        return _extract_csrf(cloud_html)

    def _seed_device_and_incident(self, owner_id: str, label: str = "Workstation-1"):
        dev_id = str(uuid.uuid4())
        inc_id = str(uuid.uuid4())
        now_ts = time.time()
        occurred_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.backend.devices[dev_id] = {
            "id": dev_id,
            "owner_id": owner_id,
            "agent_device_id": f"bb-{uuid.uuid4().hex[:12]}",
            "label": label,
            "hostname_hash": "a" * 16,
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
            "last_seen_at": occurred_iso,
            "revoked_at": None,
            "created_at": occurred_iso,
            "updated_at": occurred_iso,
        }
        self.backend.incidents[inc_id] = {
            "id": inc_id,
            "owner_id": owner_id,
            "device_id": dev_id,
            "local_incident_id": f"INC-20261210-{uuid.uuid4().hex[:6].upper()}",
            "occurred_at": occurred_iso,
            "title": "Suspected CPU Saturation",
            "severity": "WARN",
            "category": "RESOURCE",
            "summary": "Sustained elevated CPU load recorded.",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "CPU_ANOMALY",
            "is_simulated": False,
        }
        self.backend.incident_events[inc_id] = [
            {
                "event_order": 0,
                "offset_seconds": -10,
                "event_time": "11:59:50",
                "category": "RESOURCE",
                "severity": "WARN",
                "message": "CPU exceeded 85%",
            }
        ]
        self.backend.incident_snapshots[inc_id] = {
            "incident_id": inc_id,
            "owner_id": owner_id,
            "device_id": dev_id,
            "window_seconds": 300,
            "sample_count": 3,
            "cpu_peak": 90.0,
            "memory_peak": 65.0,
            "disk_peak": 50.0,
            "duration_seconds": 10,
            "telemetry_series": [
                {"timestamp": now_ts - 10, "offset_seconds": -10, "cpu": 86.0, "mem": 64.0, "disk": 50.0, "net_sent": 1024, "net_recv": 2048, "processes": []},
                {"timestamp": now_ts - 5, "offset_seconds": -5, "cpu": 90.0, "mem": 65.0, "disk": 50.0, "net_sent": 1024, "net_recv": 2048, "processes": []},
                {"timestamp": now_ts, "offset_seconds": 0, "cpu": 88.0, "mem": 65.0, "disk": 50.0, "net_sent": 1024, "net_recv": 2048, "processes": []},
            ],
            "relationship_map": {"nodes": [], "edges": []},
            "detection_context": {},
        }
        return dev_id, inc_id

    def test_pricing_page_configurable_plans_and_closed_beta_coming_soon(self):
        app = self._make_app()
        c = app.test_client()
        res = c.get("/pricing", base_url="https://blackbox.example.com")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        for expected in ("₹0", "₹299", "₹999", "COMING SOON", "CLOSED BETA", "NO SILENT DELETION"):
            self.assertIn(expected, html)
        for forbidden in ("50% OFF", "limited-time discount", "10,000+ customers", "trusted by"):
            self.assertNotIn(forbidden.lower(), html.lower())

        # Verify plan prices & quotas are dynamically configurable via JSON override
        custom = load_plan_catalog(
            env_override_json=json.dumps({"PRO": {"price_monthly": 349, "max_active_devices": 7, "telemetry_retention_days": 21}})
        )
        self.assertEqual(custom["PRO"].price_monthly, 349)
        self.assertEqual(custom["PRO"].max_active_devices, 7)
        self.assertEqual(custom["PRO"].telemetry_retention_days, 21)

    def test_phase6a_sql_migrations_rls_immutable_audit_and_concurrent_pair_lock(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        def _strip_comments(sql):
            return "\n".join(ln for ln in sql.splitlines() if not ln.strip().startswith("--"))

        schema_sql = _strip_comments(_read("supabase", "migrations", "202612110001_phase6a_subscriptions_schema.sql"))
        rls_raw = _read("supabase", "migrations", "202612110002_phase6a_subscriptions_rls_and_grants.sql")
        rls_sql = _strip_comments(rls_raw)

        # All 4 tables defined, single-transaction safe, pg_catalog.now() only
        for tbl in (
            "public.subscription_plans",
            "public.user_subscriptions",
            "public.subscription_entitlement_overrides",
            "public.subscription_audit_logs",
        ):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", schema_sql)
            self.assertRegex(rls_sql, rf"ALTER TABLE {re.escape(tbl)}\s+ENABLE ROW LEVEL SECURITY;")
            self.assertRegex(rls_sql, rf"ALTER TABLE {re.escape(tbl)}\s+FORCE ROW LEVEL SECURITY;")
            self.assertRegex(rls_sql, rf"REVOKE ALL ON TABLE {re.escape(tbl)}\s+FROM PUBLIC, anon, authenticated, service_role;")

        self.assertNotIn("timezone('utc', now())", schema_sql.lower())
        self.assertNotIn("CONCURRENTLY", schema_sql.upper())
        self.assertNotIn("CREATE EXTENSION", schema_sql.upper())
        self.assertEqual(schema_sql.count("$$") % 2, 0)

        # Every function declares empty search_path = ''
        fn_count = len(re.findall(r"CREATE OR REPLACE FUNCTION\s+public\.", schema_sql))
        empty_sp = len(re.findall(r"SET\s+search_path\s*=\s*''", schema_sql))
        self.assertGreaterEqual(fn_count, 5)
        self.assertEqual(empty_sp, fn_count)

        # Concurrent pairing quota lock + Beta backfill + immutable audit trigger
        self.assertIn("FROM public.profiles AS p", schema_sql)
        self.assertIn("FOR UPDATE;", schema_sql)
        self.assertIn("DEVICE_QUOTA_EXCEEDED", schema_sql)
        self.assertIn("BETA_GRANDFATHERED", schema_sql)
        self.assertIn("prevent_subscription_audit_update", schema_sql)

        # RLS & Grants: ZERO anon grants, ZERO authenticated write grants on subscription tables, no schema-wide revokes
        self.assertNotIn("TO anon;", rls_sql)
        self.assertNotIn("ALL TABLES IN SCHEMA", rls_sql.upper())
        self.assertNotIn("ALL FUNCTIONS IN SCHEMA", rls_sql.upper())
        auth_section = _strip_comments(
            rls_raw.split("-- 4. MINIMUM READ-ONLY GRANTS")[1].split("-- 5. MULTI-TENANT RLS")[0]
        )
        for write_kw in ("INSERT", "UPDATE", "DELETE"):
            self.assertNotIn(write_kw, auth_section, f"Authenticated role must NOT have {write_kw} on subscription tables")
        self.assertNotIn("external_customer_id", auth_section)
        self.assertNotIn("external_subscription_id", auth_section)
        # Audit logs have zero UPDATE or DELETE grants even for service_role
        self.assertNotRegex(rls_sql, r"(UPDATE|DELETE)[^\n]*ON TABLE public\.subscription_audit_logs")

        # Edge Functions handle DEVICE_QUOTA_EXCEEDED and retention clamping
        pair_ts = _read("supabase", "functions", "pair-device", "index.ts")
        manage_ts = _read("supabase", "functions", "device-manage", "index.ts")
        self.assertIn("DEVICE_QUOTA_EXCEEDED", pair_ts)
        self.assertIn("DEVICE_QUOTA_EXCEEDED", manage_ts)
        self.assertIn("get_effective_entitlements", manage_ts)

    def test_server_side_plan_restrictions_api_bypass_and_beta_grandfathering(self):
        app = self._make_app(enforcement_mode="enforce")

        # Seed 1 device + 1 incident for FREE user, PRO user, and BETA user
        free_dev, free_inc = self._seed_device_and_incident(self.free_user["id"], "Free-Box")
        _, pro_inc = self._seed_device_and_incident(self.pro_user["id"], "Pro-Box")
        _, beta_inc = self._seed_device_and_incident(self.beta_user["id"], "Beta-Box")

        # --- FREE USER (1 device max, 3d history, Time Machine & PDF/JSON locked) ---
        c_free = app.test_client()
        csrf_free = self._login(c_free, "free@example.com", "StrongPass!111")

        # Already at 1/1 active devices -> new pairing code blocked with 403 DEVICE_QUOTA_EXCEEDED
        r_quota = c_free.post(
            "/api/cloud/pairing-codes",
            json={"label": "Second-Box", "ttl_minutes": 10},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_quota.status_code, 403)
        self.assertEqual(r_quota.get_json()["error_code"], "DEVICE_QUOTA_EXCEEDED")

        # Re-pairing/rotating existing ACTIVE device (target_device_id) is STILL allowed!
        r_rotate_pair = c_free.post(
            "/api/cloud/pairing-codes",
            json={"label": "Free-Box", "target_device_id": free_dev},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_rotate_pair.status_code, 201)

        # Direct API bypass attempts for PDF and JSON reports are blocked with 403 FEATURE_LOCKED
        r_pdf = c_free.get(f"/api/cloud/incidents/{free_inc}/report.pdf", base_url="https://blackbox.example.com")
        self.assertEqual(r_pdf.status_code, 403)
        self.assertEqual(r_pdf.get_json()["error_code"], "FEATURE_LOCKED")

        r_json = c_free.get(f"/api/cloud/incidents/{free_inc}/report.json", base_url="https://blackbox.example.com")
        self.assertEqual(r_json.status_code, 403)
        self.assertEqual(r_json.get_json()["error_code"], "FEATURE_LOCKED")

        # Incident detail returns basic summary metadata while locking full 5-min Time Machine series
        r_det = c_free.get(f"/api/cloud/incidents/{free_inc}", base_url="https://blackbox.example.com")
        self.assertEqual(r_det.status_code, 200)
        det_data = r_det.get_json()
        self.assertEqual(det_data["incident"]["title"], "Suspected CPU Saturation")
        self.assertTrue(det_data["entitlement"]["time_machine_locked"])
        self.assertEqual(det_data["reconstruction"]["telemetry_series"], [])
        self.assertIsNone(det_data["report_urls"]["pdf"])

        # Telemetry history query `range=7d` is clamped to FREE plan's 3-day window
        r_tel = c_free.get("/api/cloud/telemetry?range=7d", base_url="https://blackbox.example.com")
        self.assertEqual(r_tel.status_code, 200)
        tr_meta = r_tel.get_json()["time_range"]
        self.assertTrue(tr_meta["range_clamped"])
        self.assertEqual(tr_meta["plan_retention_days"], 3)

        # Retention API clamps requested 30 days down to FREE plan's 3-day cap
        r_ret = c_free.post(
            "/api/cloud/retention",
            json={"retention_days": 30, "incident_retention_days": 90},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(r_ret.status_code, 200)
        self.assertEqual(self.backend.last_enforced_retention["retention_days"], 3)
        self.assertEqual(self.backend.last_enforced_retention["incident_retention_days"], 14)

        # --- PRO & BETA_GRANDFATHERED USERS retain full Time Machine + PDF/JSON + 5 devices ---
        for email, pwd, inc_id in (
            ("pro@example.com", "StrongPass!222", pro_inc),
            ("beta@example.com", "StrongPass!444", beta_inc),
        ):
            c_u = app.test_client()
            csrf_u = self._login(c_u, email, pwd)
            r_pair = c_u.post(
                "/api/cloud/pairing-codes",
                json={"label": "Extra-Node"},
                headers={"X-CSRF-Token": csrf_u},
                base_url="https://blackbox.example.com",
            )
            self.assertEqual(r_pair.status_code, 201)
            r_d = c_u.get(f"/api/cloud/incidents/{inc_id}", base_url="https://blackbox.example.com")
            self.assertEqual(r_d.status_code, 200)
            self.assertFalse(r_d.get_json()["entitlement"]["time_machine_locked"])
            self.assertGreater(len(r_d.get_json()["reconstruction"]["telemetry_series"]), 0)
            r_p = c_u.get(f"/api/cloud/incidents/{inc_id}/report.pdf", base_url="https://blackbox.example.com")
            self.assertEqual(r_p.status_code, 200)
            self.assertTrue(r_p.data.startswith(b"%PDF-1.4\n"))
            r_j = c_u.get(f"/api/cloud/incidents/{inc_id}/report.json", base_url="https://blackbox.example.com")
            self.assertEqual(r_j.status_code, 200)

    def test_concurrent_enrollment_race_strictly_enforces_active_device_quota(self):
        # FREE user has max_active_devices = 1 and currently 0 devices.
        # Pre-issue 8 valid pairing codes and race all 8 concurrently across threads.
        uid = self.free_user["id"]
        codes = []
        for idx in range(8):
            raw_code = f"RACE{idx:02d}AA-BBCC{idx:02d}DD"
            norm = raw_code.replace("-", "").upper()
            h = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            self.backend.pairing_codes[h] = {
                "id": str(uuid.uuid4()),
                "owner_id": uid,
                "target_device_id": None,
                "code_hash": h,
                "label": f"Race-Node-{idx}",
                "used_at": None,
                "revoked_at": None,
            }
            codes.append((raw_code, f"bb-race-device-{idx:02d}"))

        def _worker(args):
            code, dev_id = args
            return self.backend.atomic_pair_with_code(code, dev_id, label=dev_id)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, codes))

        succeeded = [r for r in results if r[0] == 201]
        quota_rejected = [r for r in results if r[0] == 403 and r[1].get("error_code") == "DEVICE_QUOTA_EXCEEDED"]
        active_devices = [
            d for d in self.backend.devices.values() if d["owner_id"] == uid and d["status"] == "ACTIVE"
        ]
        self.assertEqual(len(succeeded), 1, f"Exactly 1 concurrent enrollment may succeed; got {results}")
        self.assertEqual(len(quota_rejected), 7)
        self.assertEqual(len(active_devices), 1)

    def test_downgrade_preserves_customer_data_and_billing_dashboard_previews(self):
        # Seed 3 active devices + incidents for PRO user, then downgrade to FREE (limit 1)
        seeded = [self._seed_device_and_incident(self.pro_user["id"], f"Node-{i}") for i in range(3)]
        self.backend.set_subscription(self.pro_user["id"], "FREE", "ACTIVE", beta_grandfathered=False)

        # ZERO silent deletion: all 3 devices & all 3 incidents remain intact!
        owner_devs = [d for d in self.backend.devices.values() if d["owner_id"] == self.pro_user["id"]]
        owner_incs = [i for i in self.backend.incidents.values() if i["owner_id"] == self.pro_user["id"]]
        self.assertEqual(len(owner_devs), 3)
        self.assertEqual(len(owner_incs), 3)

        app = self._make_app(enforcement_mode="enforce")
        c = app.test_client()
        csrf = self._login(c, "pro@example.com", "StrongPass!222")

        # Billing page & API render mock-labeled status + over-quota details
        page = c.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(page.status_code, 200)
        self.assertIn("MOCK BILLING PREVIEW", page.get_data(as_text=True))

        b_res = c.get("/api/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(b_res.status_code, 200)
        b_data = b_res.get_json()
        self.assertTrue(b_data["is_mock_billing"])
        self.assertFalse(b_data["payments_enabled"])
        self.assertTrue(b_data["entitlement"]["usage"]["over_device_quota"])
        self.assertEqual(b_data["entitlement"]["usage"]["excess_active_devices"], 2)
        self.assertFalse(b_data["entitlement"]["usage"]["can_enroll_new_device"])

        # Preview upgrading back to BUSINESS (read-only simulation, never mutates subscription!)
        prev_res = c.post(
            "/api/cloud/billing/preview-change",
            json={"target_plan_code": "BUSINESS"},
            headers={"X-CSRF-Token": csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(prev_res.status_code, 200)
        prev = prev_res.get_json()
        self.assertTrue(prev["is_mock_preview"])
        self.assertEqual(prev["direction"], "UPGRADE")
        self.assertTrue(prev["preserves_existing_data"])
        # Confirm subscription was NOT mutated by preview
        self.assertEqual(self.backend.user_subscriptions[self.pro_user["id"]]["plan_code"], "FREE")

        # Preview downgrade from PRO with 3 active devices -> FREE warns of excess without deleting
        pro_ent = resolve_user_entitlements(
            {"plan_code": "PRO", "status": "ACTIVE"}, active_device_count=3
        )
        down_prev = build_plan_change_preview(pro_ent, "FREE")
        self.assertEqual(down_prev["direction"], "DOWNGRADE")
        self.assertTrue(down_prev["over_device_limit_on_target"])
        self.assertEqual(down_prev["excess_devices_on_target"], 2)
        self.assertTrue(down_prev["preserves_existing_data"])
        self.assertIn("Full 5-Minute Cloud Time Machine", down_prev["features_restricted"])

        # Existing devices can still be seen cleanly even while over quota
        devs_res = c.get("/api/cloud/devices", base_url="https://blackbox.example.com")
        self.assertEqual(devs_res.status_code, 200)
        self.assertEqual(len(devs_res.get_json()["devices"]), 3)
        self.assertEqual(len(seeded), 3)

    def test_subscription_tampering_and_cross_account_isolation(self):
        app = self._make_app(enforcement_mode="enforce")
        c_free = app.test_client()
        c_biz = app.test_client()
        csrf_free = self._login(c_free, "free@example.com", "StrongPass!111")
        self._login(c_biz, "biz@example.com", "StrongPass!333")

        # 1. Direct customer mutation to /api/cloud/billing/subscription is always 403
        for method in ("post", "patch", "put", "delete"):
            res = getattr(c_free, method)(
                "/api/cloud/billing/subscription",
                json={"plan_code": "BUSINESS", "status": "ACTIVE"},
                headers={"X-CSRF-Token": csrf_free},
                base_url="https://blackbox.example.com",
            )
            self.assertEqual(res.status_code, 403)
            self.assertEqual(res.get_json()["error_code"], "SUBSCRIPTION_SELF_MUTATION_FORBIDDEN")

        # 2. Tampering attempt via /api/cloud/account profile endpoint is rejected (403)
        tamper = c_free.post(
            "/api/cloud/account",
            json={"display_name": "Free Op", "plan_code": "BUSINESS", "max_active_devices": 99},
            headers={"X-CSRF-Token": csrf_free},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(tamper.status_code, 403)
        self.assertEqual(tamper.get_json()["error_code"], "SUBSCRIPTION_TAMPERING_REJECTED")
        self.assertEqual(self.backend.user_subscriptions[self.free_user["id"]]["plan_code"], "FREE")

        # 3. Direct PostgREST write to user_subscriptions with user JWT is rejected (403)
        free_tok, _ = self.backend._issue_tokens(self.free_user["id"])
        status, _, _ = self.backend.transport(
            "PATCH",
            "https://mockproj.supabase.co/rest/v1/user_subscriptions",
            {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {free_tok}"},
            json.dumps({"plan_code": "BUSINESS"}).encode("utf-8"),
            5.0,
        )
        self.assertEqual(status, 403)

        # 4. Cross-account isolation: FREE user cannot read BUSINESS user's subscription or audit logs
        status_r, _, raw_r = self.backend.transport(
            "GET",
            f"https://mockproj.supabase.co/rest/v1/user_subscriptions?owner_id=eq.{self.biz_user['id']}",
            {"apikey": "sb_publishable_mock_key", "Authorization": f"Bearer {free_tok}"},
            None,
            5.0,
        )
        self.assertEqual(status_r, 200)
        self.assertEqual(json.loads(raw_r.decode("utf-8")), [])

        free_bill = c_free.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        biz_bill = c_biz.get("/api/cloud/billing", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(free_bill["entitlement"]["plan_code"], "FREE")
        self.assertEqual(biz_bill["entitlement"]["plan_code"], "BUSINESS")
        self.assertTrue(biz_bill["entitlement"]["features"]["fleet_analytics"])
        self.assertFalse(free_bill["entitlement"]["features"]["fleet_analytics"])
        for lg in free_bill["audit_logs"]:
            self.assertEqual(lg["owner_id"], self.free_user["id"])

    def test_capacity_estimator_and_closed_beta_preservations(self):
        free_cap = estimate_plan_storage_and_capacity(DEFAULT_PLANS["FREE"])
        pro_cap = estimate_plan_storage_and_capacity(DEFAULT_PLANS["PRO"])
        biz_cap = estimate_plan_storage_and_capacity(DEFAULT_PLANS["BUSINESS"])
        self.assertLess(free_cap["total_mb_per_device"], pro_cap["total_mb_per_device"])
        self.assertLess(pro_cap["total_mb_per_device"], biz_cap["total_mb_per_device"])
        self.assertEqual(free_cap["ingest_edge_calls_per_device_month_24x7"], 43200)
        # Verify Closed Beta public signup remains disabled by default in cloud_public
        app = self._make_app(enforcement_mode="beta_grandfather")
        self.assertFalse(app.config["CLOUD_CLIENT"].config.public_signup_enabled)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell session env-isolation test runs on Windows")
    def test_run_agent_ps1_zero_env_leakage_into_calling_powershell_session(self):
        zip_bytes, _, _ = build_windows_agent_bundle()
        with tempfile.TemporaryDirectory(prefix="dbb_env_iso_") as tmp_root:
            ext_dir = os.path.join(tmp_root, "extracted")
            custom_install = os.path.join(tmp_root, "IsolatedInstall", "Agent")
            custom_data = os.path.join(tmp_root, "IsolatedInstall", "Data")
            orig_dir = os.path.join(tmp_root, "OriginalCaller")
            os.makedirs(orig_dir, exist_ok=True)
            orig_db = os.path.join(orig_dir, "original_blackbox.db")
            orig_cred = os.path.join(orig_dir, "original_credentials.json")

            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                zf.extractall(ext_dir)

            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("BLACKBOX_", "SUPABASE_", "FLASK_", "APP_MODE"))
            }

            # 1. Install into isolated custom dir
            inst = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(ext_dir, "install_agent.ps1"),
                    "-InstallDir",
                    custom_install,
                    "-DataDir",
                    custom_data,
                    "-PythonExe",
                    sys.executable,
                    "-SkipVenv",
                    "-AcceptConsent",
                ],
                cwd=ext_dir,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(inst.returncode, 0, f"Install failed:\n{inst.stdout}\n{inst.stderr}")

            # 2. Invoke run_agent.ps1 directly inside the SAME PowerShell session that holds
            #    original agent env vars and working directory — verify ZERO leakage afterward!
            run_ps1 = os.path.join(custom_install, "run_agent.ps1")
            ps_probe = (
                f"Set-Location '{orig_dir}'; "
                f"$env:BLACKBOX_DB_PATH = '{orig_db}'; "
                f"$env:BLACKBOX_DEVICE_CREDENTIAL_FILE = '{orig_cred}'; "
                "Remove-Item Env:BLACKBOX_IDENTITY_FILE, Env:PYTHONPATH, Env:BLACKBOX_CLOUD_SYNC_ENABLED -ErrorAction SilentlyContinue; "
                f"& '{run_ps1}' --once | Out-Null; "
                "$rc = $LASTEXITCODE; "
                "$out = [ordered]@{"
                "  rc = $rc;"
                "  db_path = [System.Environment]::GetEnvironmentVariable('BLACKBOX_DB_PATH', 'Process');"
                "  cred_file = [System.Environment]::GetEnvironmentVariable('BLACKBOX_DEVICE_CREDENTIAL_FILE', 'Process');"
                "  id_file = [System.Environment]::GetEnvironmentVariable('BLACKBOX_IDENTITY_FILE', 'Process');"
                "  py_path = [System.Environment]::GetEnvironmentVariable('PYTHONPATH', 'Process');"
                "  sync_flag = [System.Environment]::GetEnvironmentVariable('BLACKBOX_CLOUD_SYNC_ENABLED', 'Process');"
                "  cwd = (Get-Location).Path"
                "}; "
                "$out | ConvertTo-Json -Compress"
            )
            probe = subprocess.run(
                ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_probe],
                cwd=orig_dir,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(probe.returncode, 0, f"Probe failed:\n{probe.stdout}\n{probe.stderr}")
            state = json.loads(probe.stdout.strip().splitlines()[-1])

            self.assertEqual(state["rc"], 0)
            self.assertEqual(state["db_path"], orig_db, "run_agent.ps1 leaked BLACKBOX_DB_PATH into caller session!")
            self.assertEqual(state["cred_file"], orig_cred, "run_agent.ps1 leaked BLACKBOX_DEVICE_CREDENTIAL_FILE into caller session!")
            self.assertIsNone(state["id_file"], "run_agent.ps1 leaked BLACKBOX_IDENTITY_FILE into caller session!")
            self.assertIsNone(state["py_path"], "run_agent.ps1 leaked PYTHONPATH into caller session!")
            self.assertIsNone(state["sync_flag"], "run_agent.ps1 leaked BLACKBOX_CLOUD_SYNC_ENABLED into caller session!")
            self.assertEqual(os.path.normcase(state["cwd"]), os.path.normcase(orig_dir))

            # Verify isolated DB received telemetry AND original DB was NEVER touched!
            self.assertFalse(os.path.exists(orig_db), "Isolated agent must never write to caller's original DB!")
            custom_db = os.path.join(custom_data, "blackbox.db")
            self.assertTrue(os.path.isfile(custom_db))
            conn = sqlite3.connect(custom_db)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM metrics_history").fetchone()[0]
            finally:
                conn.close()
            self.assertGreaterEqual(cnt, 1)

            # Clean uninstall
            uninst = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(custom_install, "uninstall_agent.ps1"),
                    "-InstallDir",
                    custom_install,
                    "-DataDir",
                    custom_data,
                    "-PurgeData",
                ],
                cwd=tmp_root,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(uninst.returncode, 0, f"Uninstall failed:\n{uninst.stdout}\n{uninst.stderr}")

    def test_billing_preview_all_three_buttons_json_form_csrf_and_read_only(self):
        # Seed 2 active devices + incidents for BETA_GRANDFATHERED PRO account
        self._seed_device_and_incident(self.beta_user["id"], "Beta-Node-1")
        self._seed_device_and_incident(self.beta_user["id"], "Beta-Node-2")

        before_sub = dict(self.backend.user_subscriptions[self.beta_user["id"]])
        before_audit_count = len(self.backend.subscription_audit_logs)
        before_dev_count = sum(1 for d in self.backend.devices.values() if d["owner_id"] == self.beta_user["id"])
        before_inc_count = sum(1 for i in self.backend.incidents.values() if i["owner_id"] == self.beta_user["id"])

        app = self._make_app(enforcement_mode="enforce")
        c = app.test_client()
        self._login(c, "beta@example.com", "StrongPass!444")

        # 1. Inspect actual rendered /cloud/billing HTML buttons and body CSRF token
        billing_page = c.get("/cloud/billing", base_url="https://blackbox.example.com")
        self.assertEqual(billing_page.status_code, 200)
        html = billing_page.get_data(as_text=True)

        body_csrf_match = re.search(r'<body[^>]*data-csrf="([^"]+)"', html)
        self.assertIsNotNone(body_csrf_match, "Billing page body must expose data-csrf for CloudCore")
        page_csrf = body_csrf_match.group(1)

        rendered_codes = re.findall(r'class="[^"]*billing-preview-btn[^"]*"[^>]*data-plan-code="([A-Z]+)"', html)
        self.assertEqual(rendered_codes, ["FREE", "PRO", "BUSINESS"])
        for code in ("free", "pro", "business"):
            self.assertIn(f'id="btn-preview-plan-{code}"', html)
        self.assertIn('data-preview-endpoint="/api/cloud/billing/preview-change"', html)

        # Static guard: cloud_billing.js must NOT pre-stringify body when calling CloudCore.apiFetch
        with open(os.path.join(ROOT, "static", "js", "cloud_billing.js"), "r", encoding="utf-8") as fh:
            billing_js = fh.read()
        self.assertNotIn("body: JSON.stringify(", billing_js)
        self.assertIn("body: { target_plan_code: target }", billing_js)
        self.assertIn("CloudCore.registerRefresh(loadBilling)", billing_js)

        expected = {
            "FREE": {
                "direction": "DOWNGRADE",
                "device_limit_delta": -4,
                "retention_days_delta": -11,
                "price_delta_monthly": -299,
                "price_delta_display": "-₹299/month",
                "over_limit": True,
                "excess": 1,
                "gained": [],
                "restricted_contains": "Full 5-Minute Cloud Time Machine",
            },
            "PRO": {
                "direction": "CURRENT",
                "device_limit_delta": 0,
                "retention_days_delta": 0,
                "price_delta_monthly": 0,
                "price_delta_display": "₹0/month",
                "over_limit": False,
                "excess": 0,
                "gained": [],
                "restricted_contains": None,
            },
            "BUSINESS": {
                "direction": "UPGRADE",
                "device_limit_delta": 15,
                "retention_days_delta": 16,
                "price_delta_monthly": 700,
                "price_delta_display": "+₹700/month",
                "over_limit": False,
                "excess": 0,
                "gained": ["Fleet Reliability & Storage Analytics"],
                "restricted_contains": None,
            },
        }

        # 2. Submit all 3 plan codes as BOTH JSON (CloudCore.apiFetch wire format) and form POST
        for code in rendered_codes:
            spec = expected[code]
            for mode in ("json", "form"):
                if mode == "json":
                    res = c.post(
                        "/api/cloud/billing/preview-change",
                        json={"target_plan_code": code},
                        headers={"X-CSRF-Token": page_csrf},
                        base_url="https://blackbox.example.com",
                    )
                else:
                    res = c.post(
                        "/api/cloud/billing/preview-change",
                        data={"csrf_token": page_csrf, "target_plan_code": code},
                        base_url="https://blackbox.example.com",
                    )
                self.assertEqual(res.status_code, 200, f"{code} ({mode}) failed: {res.get_data(as_text=True)}")
                data = res.get_json()
                self.assertTrue(data["is_mock_preview"])
                self.assertFalse(data["payments_enabled"])
                self.assertTrue(data["preserves_existing_data"])
                self.assertEqual(data["target_plan_code"], code)
                self.assertEqual(data["direction"], spec["direction"])
                self.assertEqual(data["device_limit_delta"], spec["device_limit_delta"])
                self.assertEqual(data["retention_days_delta"], spec["retention_days_delta"])
                self.assertEqual(data["price_delta_monthly"], spec["price_delta_monthly"])
                self.assertEqual(data["price_delta_display"], spec["price_delta_display"])
                self.assertEqual(data["over_device_limit_on_target"], spec["over_limit"])
                self.assertEqual(data["excess_devices_on_target"], spec["excess"])
                self.assertEqual(data["features_gained"], spec["gained"])
                if spec["restricted_contains"]:
                    self.assertIn(spec["restricted_contains"], data["features_restricted"])
                else:
                    self.assertEqual(data["features_restricted"], [])
                self.assertEqual(data["current_plan"]["plan_code"], "PRO")
                self.assertEqual(data["target_plan"]["plan_code"], code)

        # 3. Preserve CSRF enforcement & strict server-side plan validation
        no_csrf = c.post(
            "/api/cloud/billing/preview-change",
            json={"target_plan_code": "BUSINESS"},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(no_csrf.status_code, 400)
        self.assertIn("CSRF", no_csrf.get_json()["error"])

        missing_plan = c.post(
            "/api/cloud/billing/preview-change",
            json={},
            headers={"X-CSRF-Token": page_csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(missing_plan.status_code, 400)
        self.assertEqual(missing_plan.get_json()["error"], "target_plan_code is required.")

        invalid_plan = c.post(
            "/api/cloud/billing/preview-change",
            json={"target_plan_code": "UNLIMITED_HACK"},
            headers={"X-CSRF-Token": page_csrf},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(invalid_plan.status_code, 400)
        self.assertIn("Unknown subscription plan", invalid_plan.get_json()["error"])

        # 4. Preview actions NEVER modify subscription, audit logs, devices, or incidents
        self.assertEqual(self.backend.user_subscriptions[self.beta_user["id"]], before_sub)
        self.assertEqual(len(self.backend.subscription_audit_logs), before_audit_count)
        self.assertEqual(
            sum(1 for d in self.backend.devices.values() if d["owner_id"] == self.beta_user["id"]),
            before_dev_count,
        )
        self.assertEqual(
            sum(1 for i in self.backend.incidents.values() if i["owner_id"] == self.beta_user["id"]),
            before_inc_count,
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for real JS browser-click regression test")
    def test_billing_js_executes_real_cloud_core_and_billing_click_handlers(self):
        """
        Executes the actual static/js/cloud_core.js + static/js/cloud_billing.js
        files against a live local Flask HTTP server, clicking Free, Pro, and
        Business preview buttons end-to-end without page reloads.
        """
        from werkzeug.serving import make_server

        self._seed_device_and_incident(self.pro_user["id"], "LiveJS-Node-1")
        self._seed_device_and_incident(self.pro_user["id"], "LiveJS-Node-2")
        before_sub = dict(self.backend.user_subscriptions[self.pro_user["id"]])

        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="http://127.0.0.1",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode="enforce",
        )
        client = SupabaseClient(config=cfg, transport=self.backend.transport)
        flask_app = app_module.create_app(
            cloud_client=client,
            app_mode="cloud_public",
            secret_key=STRONG_TEST_SECRET,
            rate_limiter=SlidingWindowRateLimiter(enabled=False),
        )
        flask_app.config["SESSION_COOKIE_SECURE"] = False

        server = make_server("127.0.0.1", 0, flask_app)
        port = server.server_port
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        node_script = r"""
const fs = require('fs');
const http = require('http');
const vm = require('vm');

const baseUrl = process.argv[1];
const corePath = process.argv[2];
const billingPath = process.argv[3];
const email = process.argv[4];
const password = process.argv[5];

function rawReq(method, path, headers, body) {
    return new Promise((resolve, reject) => {
        const u = new URL(path, baseUrl);
        const req = http.request(
            {
                hostname: u.hostname,
                port: u.port,
                path: u.pathname + u.search,
                method,
                headers: headers || {},
            },
            (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => {
                    resolve({
                        status: res.statusCode,
                        headers: res.headers,
                        body: Buffer.concat(chunks).toString('utf8'),
                    });
                });
            }
        );
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
    });
}

class FakeClassList {
    constructor() { this.set = new Set(); }
    add(c) { this.set.add(c); }
    remove(c) { this.set.delete(c); }
    toggle(c, force) {
        if (force === undefined) {
            if (this.set.has(c)) this.set.delete(c); else this.set.add(c);
        } else if (force) {
            this.set.add(c);
        } else {
            this.set.delete(c);
        }
    }
    contains(c) { return this.set.has(c); }
}

class FakeEl {
    constructor(tag, id, attrs) {
        this.tagName = (tag || 'div').toUpperCase();
        this.id = id || '';
        this.attrs = Object.assign({}, attrs || {});
        this.dataset = {};
        this.style = { display: '' };
        this.className = '';
        this.classList = new FakeClassList();
        this.children = [];
        this.listeners = {};
        this._text = '';
        this.disabled = false;
    }
    set textContent(v) { this._text = String(v == null ? '' : v); this.children = []; }
    get textContent() {
        if (this.children.length > 0) return this.children.map((c) => c.textContent).join('\n');
        return this._text;
    }
    set innerText(v) { this.textContent = v; }
    get innerText() { return this.textContent; }
    set innerHTML(v) { this._text = String(v || ''); this.children = []; }
    appendChild(child) { this.children.push(child); return child; }
    append(...nodes) { nodes.forEach((n) => this.appendChild(n)); }
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null; }
    setAttribute(k, v) { this.attrs[k] = String(v); }
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); }
    async triggerClick() {
        let prevented = false;
        const evt = { preventDefault() { prevented = true; } };
        for (const fn of (this.listeners.click || [])) {
            await fn(evt);
        }
        return prevented;
    }
}

(async () => {
    // 1. Login via real Flask /auth/login form to obtain real signed session cookie
    const loginGet = await rawReq('GET', '/auth/login');
    let cookieJar = (loginGet.headers['set-cookie'] || []).map((c) => c.split(';')[0]).join('; ');
    const csrfM = loginGet.body.match(/name="csrf_token"\s+value="([^"]+)"/);
    if (!csrfM) throw new Error('Missing login CSRF token');
    const formBody = `csrf_token=${encodeURIComponent(csrfM[1])}&email=${encodeURIComponent(email)}&password=${encodeURIComponent(password)}`;
    const loginPost = await rawReq(
        'POST',
        '/auth/login',
        { 'Content-Type': 'application/x-www-form-urlencoded', Cookie: cookieJar },
        formBody
    );
    if (loginPost.status !== 302) throw new Error('Login failed: HTTP ' + loginPost.status);
    if (loginPost.headers['set-cookie']) {
        cookieJar = loginPost.headers['set-cookie'].map((c) => c.split(';')[0]).join('; ');
    }

    // 2. Fetch real rendered /cloud/billing HTML and extract data-csrf & preview buttons
    const billHtmlRes = await rawReq('GET', '/cloud/billing', { Cookie: cookieJar });
    if (billHtmlRes.status !== 200) throw new Error('Billing page failed: HTTP ' + billHtmlRes.status);
    const bodyCsrf = (billHtmlRes.body.match(/<body[^>]*data-csrf="([^"]+)"/) || [])[1] || '';
    const planCodes = [...billHtmlRes.body.matchAll(/class="[^"]*billing-preview-btn[^"]*"[^>]*data-plan-code="([A-Z]+)"/g)].map((m) => m[1]);

    const elById = {};
    const makeId = (id, tag, attrs) => {
        const el = new FakeEl(tag || 'div', id, attrs);
        elById[id] = el;
        return el;
    };
    [
        'billing-error', 'billing-over-quota-banner', 'bill-features-list', 'bill-preview-result',
        'bill-audit-body', 'bill-plan-name', 'bill-plan-price', 'bill-plan-status', 'bill-plan-source',
        'bill-device-usage', 'bill-device-slots', 'bill-retention-days', 'bill-incident-cap',
        'bill-usage-pct', 'bill-usage-bar', 'bill-storage-est', 'cloud-tz-label', 'cloud-offline-banner',
        'cloud-refresh-pill', 'cloud-refresh-label'
    ].forEach((id) => makeId(id));
    makeId('bill-preview-buttons', 'div', { 'data-preview-endpoint': '/api/cloud/billing/preview-change' });
    const buttons = planCodes.map((code) =>
        makeId(`btn-preview-plan-${code.toLowerCase()}`, 'button', { 'data-plan-code': code, 'aria-pressed': 'false' })
    );

    const domListeners = {};
    const capturedRequests = [];
    let reloadAttempted = false;

    const fakeDoc = {
        hidden: false,
        body: { dataset: { csrf: bodyCsrf } },
        getElementById: (id) => elById[id] || null,
        querySelectorAll: (sel) => (sel === '.billing-preview-btn' ? buttons : []),
        createElement: (tag) => new FakeEl(tag),
        addEventListener: (ev, fn) => { (domListeners[ev] = domListeners[ev] || []).push(fn); },
    };

    const fakeWindow = {
        location: {
            pathname: '/cloud/billing',
            set href(_) { reloadAttempted = true; },
            reload() { reloadAttempted = true; },
        },
        addEventListener() {},
    };

    async function fakeFetch(url, opts) {
        const headers = Object.assign({ Cookie: cookieJar }, (opts && opts.headers) || {});
        capturedRequests.push({
            url,
            method: (opts && opts.method) || 'GET',
            contentType: headers['Content-Type'] || headers['content-type'] || null,
            hasCsrf: !!headers['X-CSRF-Token'],
            body: opts ? opts.body : null,
        });
        const resp = await rawReq((opts && opts.method) || 'GET', url, headers, opts ? opts.body : null);
        return {
            ok: resp.status >= 200 && resp.status < 300,
            status: resp.status,
            async json() { return JSON.parse(resp.body); },
        };
    }

    const ctx = vm.createContext({
        window: fakeWindow,
        document: fakeDoc,
        fetch: fakeFetch,
        FormData: class FormData {},
        Intl,
        Date,
        Number,
        String,
        Array,
        Object,
        JSON,
        Math,
        Error,
        TypeError,
        encodeURIComponent,
        setInterval: () => 1,
        clearInterval: () => {},
        console,
    });

    vm.runInContext(fs.readFileSync(corePath, 'utf8'), ctx);
    vm.runInContext(fs.readFileSync(billingPath, 'utf8'), ctx);

    // Fire DOMContentLoaded (runs CloudCore.init() then initBillingPage())
    for (const fn of (domListeners.DOMContentLoaded || [])) {
        fn();
    }
    await new Promise((r) => setTimeout(r, 80));

    const results = [];
    for (const btn of buttons) {
        const code = btn.getAttribute('data-plan-code');
        const prevented = await btn.triggerClick();
        await new Promise((r) => setTimeout(r, 60));
        results.push({
            code,
            prevented,
            pressed: btn.getAttribute('aria-pressed'),
            activeClass: btn.classList.contains('active'),
            errorVisible: elById['billing-error'].style.display === 'block',
            errorText: elById['billing-error'].textContent,
            previewText: elById['bill-preview-result'].textContent,
        });
    }

    console.log(JSON.stringify({
        planCodes,
        reloadAttempted,
        previewRequests: capturedRequests.filter((r) => r.url.includes('preview-change')),
        results,
    }));
})().catch((err) => {
    console.error(err && err.stack ? err.stack : String(err));
    process.exit(1);
});
"""
        try:
            proc = subprocess.run(
                [
                    "node",
                    "-e",
                    node_script,
                    f"http://127.0.0.1:{port}",
                    os.path.join(ROOT, "static", "js", "cloud_core.js"),
                    os.path.join(ROOT, "static", "js", "cloud_billing.js"),
                    "pro@example.com",
                    "StrongPass!222",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(proc.returncode, 0, f"Node browser-click harness failed:\n{proc.stdout}\n{proc.stderr}")
        out = json.loads(proc.stdout.strip().splitlines()[-1])

        self.assertEqual(out["planCodes"], ["FREE", "PRO", "BUSINESS"])
        self.assertFalse(out["reloadAttempted"], "Preview button clicks must never trigger a page reload!")
        self.assertEqual(len(out["previewRequests"]), 3)

        for req, expected_code in zip(out["previewRequests"], ("FREE", "PRO", "BUSINESS")):
            self.assertEqual(req["method"], "POST")
            self.assertEqual(req["contentType"], "application/json")
            self.assertTrue(req["hasCsrf"])
            self.assertEqual(json.loads(req["body"]), {"target_plan_code": expected_code})

        by_code = {r["code"]: r for r in out["results"]}
        for code in ("FREE", "PRO", "BUSINESS"):
            r = by_code[code]
            self.assertTrue(r["prevented"])
            self.assertFalse(r["errorVisible"], f"Unexpected UI error on {code}: {r['errorText']}")
            self.assertNotIn("target_plan_code is required", r["previewText"])
            self.assertIn("SIMULATION ONLY", r["previewText"])
            self.assertIn("MONTHLY PRICE:", r["previewText"])
            self.assertIn("ACTIVE DEVICE QUOTA:", r["previewText"])
            self.assertIn("TELEMETRY RETENTION:", r["previewText"])

        self.assertIn("DOWNGRADE PREVIEW: PRO -> FREE", by_code["FREE"]["previewText"])
        self.assertIn("OVER TARGET DEVICE QUOTA", by_code["FREE"]["previewText"])
        self.assertIn("Full 5-Minute Cloud Time Machine", by_code["FREE"]["previewText"])
        self.assertIn("CURRENT PREVIEW: PRO -> PRO", by_code["PRO"]["previewText"])
        self.assertIn("UPGRADE PREVIEW: PRO -> BUSINESS", by_code["BUSINESS"]["previewText"])
        self.assertIn("Fleet Reliability & Storage Analytics", by_code["BUSINESS"]["previewText"])

        # Final check: subscription row remained strictly unchanged!
        self.assertEqual(self.backend.user_subscriptions[self.pro_user["id"]], before_sub)

    def test_phase6a_final_security_audit_sql_rls_edge_and_css_wrapping(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        def _strip_comments(sql):
            return "\n".join(ln for ln in sql.splitlines() if not ln.strip().startswith("--"))

        schema_sql = _strip_comments(_read("supabase", "migrations", "202612110001_phase6a_subscriptions_schema.sql"))
        rls_sql = _strip_comments(_read("supabase", "migrations", "202612110002_phase6a_subscriptions_rls_and_grants.sql"))
        manage_ts = _read("supabase", "functions", "device-manage", "index.ts")
        site_css = _read("static", "css", "public_site.css")

        # 1. Zero bare jsonb_build_object; zero SQL grammar expressions prefixed with pg_catalog.;
        #    every function uses empty search_path = '' & resolves RETURNS TABLE/ON CONFLICT ambiguity
        self.assertIsNone(re.search(r"(?<!pg_catalog\.)jsonb_build_object\(", schema_sql))
        for sql_expr in ("greatest", "least", "coalesce", "nullif"):
            self.assertNotIn(
                f"pg_catalog.{sql_expr}(",
                schema_sql.lower(),
                f"SQL grammar expression {sql_expr.upper()} must NEVER be prefixed with pg_catalog.!",
            )
        self.assertIn("RETURN GREATEST(1, LEAST(90, v_ent.telemetry_retention_days));", schema_sql)
        self.assertIn("#variable_conflict use_column", schema_sql)
        fn_count = len(re.findall(r"CREATE OR REPLACE FUNCTION\s+public\.", schema_sql))
        empty_sp = len(re.findall(r"SET\s+search_path\s*=\s*''", schema_sql))
        self.assertEqual(fn_count, 7)
        self.assertEqual(empty_sp, fn_count)
        self.assertNotIn("search_path = public", schema_sql.lower())

        # 2. Transaction advisory locks + FOR UPDATE + fail-closed quota check + scalar prev vars
        self.assertIn("pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(v_pc.owner_id::text, 6101))", schema_sql)
        self.assertIn("pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_owner_id::text, 6102))", schema_sql)
        self.assertIn("IF NOT FOUND OR v_ent.max_active_devices IS NULL OR v_ent.active_device_count >= v_ent.max_active_devices THEN", schema_sql)
        self.assertIn("v_found BOOLEAN := FALSE;", schema_sql)
        self.assertNotIn("v_prev IS NULL", schema_sql)

        # 3. Zero-arg auth.uid()-bound RLS helpers close direct PostgREST bypasses & fail closed on NULL
        self.assertIn("CREATE OR REPLACE FUNCTION public.current_user_telemetry_retention_days()", schema_sql)
        self.assertIn("CREATE OR REPLACE FUNCTION public.current_user_has_time_machine()", schema_sql)
        self.assertIn("REVOKE ALL ON FUNCTION public.handle_new_auth_user()", rls_sql)
        self.assertIn("REVOKE UPDATE ON TABLE public.profiles FROM authenticated;", rls_sql)
        self.assertIn("GRANT UPDATE (display_name, updated_at) ON TABLE public.profiles TO authenticated;", rls_sql)
        self.assertIn("public.current_user_telemetry_retention_days()", rls_sql)
        self.assertIn("public.current_user_has_time_machine()", rls_sql)
        self.assertNotIn("TO anon;", rls_sql)

        # 4. device-manage Edge Function fails closed (503) on non-missing-RPC entitlement errors
        self.assertIn("function isMissingEntitlementRpcError(", manage_ts)
        self.assertIn("ENTITLEMENT_LOOKUP_FAILED", manage_ts)
        self.assertIn("503", manage_ts)

        # 5. Billing preview CSS fixes word-break wrapping & adds clean pill tags
        self.assertIn(".billing-preview-card .kv-v", site_css)
        self.assertIn("word-break: normal;", site_css)
        self.assertIn("overflow-wrap: break-word;", site_css)
        self.assertIn(".billing-feature-tags", site_css)

        # 6. Staging live test uses real SupabaseClient.ingest_batch & stays locked to staging ref
        staging_test_py = _read("tests", "test_phase6a_live_staging_optional.py")
        self.assertNotIn("ingest_items", staging_test_py)
        self.assertIn("self.client.ingest_batch(", staging_test_py)
        self.assertIn('EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"', staging_test_py)
        self.assertNotIn("load_dotenv=True", staging_test_py)
        self.assertTrue(hasattr(SupabaseClient, "ingest_batch"))

    def test_entitlement_lookup_failures_and_expired_overrides_fail_closed(self):
        # 1. Explicit lookup_failed=True ALWAYS fails closed to FREE even in beta_grandfather mode
        fc = resolve_user_entitlements(
            None,
            active_device_count=0,
            override_row={"max_active_devices": 99, "cloud_time_machine_enabled": True},
            enforcement_mode="beta_grandfather",
            lookup_failed=True,
        )
        self.assertEqual(fc["plan_code"], "FREE")
        self.assertEqual(fc["entitlement_source"], "lookup_failed_fail_closed")
        self.assertEqual(fc["limits"]["max_active_devices"], 1)
        self.assertFalse(fc["features"]["cloud_time_machine"])
        self.assertFalse(fc["features"]["forensic_pdf_export"])

        # 2. Once Phase 6A tables exist, missing subscription row fails closed to FREE even in beta_grandfather mode
        missing_post_6a = resolve_user_entitlements(
            None,
            active_device_count=0,
            enforcement_mode="beta_grandfather",
            phase6a_tables_deployed=True,
        )
        self.assertEqual(missing_post_6a["plan_code"], "FREE")
        self.assertEqual(missing_post_6a["entitlement_source"], "missing_subscription_fail_closed")
        self.assertFalse(missing_post_6a["features"]["cloud_time_machine"])

        # 3. Expired & malformed overrides are strictly ignored; unexpired overrides apply
        expired = resolve_user_entitlements(
            {"plan_code": "FREE", "status": "ACTIVE"},
            override_row={
                "max_active_devices": 15,
                "cloud_time_machine_enabled": True,
                "expires_at": "2020-01-01T00:00:00Z",
            },
            enforcement_mode="enforce",
        )
        self.assertEqual(expired["limits"]["max_active_devices"], 1)
        self.assertFalse(expired["features"]["cloud_time_machine"])

        malformed = resolve_user_entitlements(
            {"plan_code": "FREE", "status": "ACTIVE"},
            override_row={
                "max_active_devices": 15,
                "cloud_time_machine_enabled": True,
                "expires_at": "not-a-valid-iso-date",
            },
            enforcement_mode="enforce",
        )
        self.assertEqual(malformed["limits"]["max_active_devices"], 1)
        self.assertFalse(malformed["features"]["cloud_time_machine"])

        active_ovr = resolve_user_entitlements(
            {"plan_code": "FREE", "status": "ACTIVE"},
            override_row={
                "max_active_devices": 12,
                "cloud_time_machine_enabled": True,
                "expires_at": "2099-01-01T00:00:00Z",
            },
            enforcement_mode="enforce",
        )
        self.assertEqual(active_ovr["limits"]["max_active_devices"], 12)
        self.assertTrue(active_ovr["features"]["cloud_time_machine"])

        # 4. Simulated DB outage (HTTP 503) on user_subscriptions under beta_grandfather mode NEVER grants PRO!
        _, free_inc = self._seed_device_and_incident(self.free_user["id"], "FailClosed-Box")
        app = self._make_app(enforcement_mode="beta_grandfather")
        c = app.test_client()
        csrf = self._login(c, "free@example.com", "StrongPass!111")

        self.backend.fail_subscription_status = 503
        try:
            r_pdf = c.get(f"/api/cloud/incidents/{free_inc}/report.pdf", base_url="https://blackbox.example.com")
            self.assertEqual(r_pdf.status_code, 503)
            r_json = c.get(f"/api/cloud/incidents/{free_inc}/report.json", base_url="https://blackbox.example.com")
            self.assertEqual(r_json.status_code, 503)
            r_pair = c.post(
                "/api/cloud/pairing-codes",
                json={"label": "Outage-Bypass-Attempt"},
                headers={"X-CSRF-Token": csrf},
                base_url="https://blackbox.example.com",
            )
            self.assertEqual(r_pair.status_code, 503)
        finally:
            self.backend.fail_subscription_status = None

        # 5. Missing user_subscriptions row when Phase 6A tables are deployed fails closed to FREE (even in beta_grandfather)
        new_user = self.backend.seed_user("norow@example.com", "StrongPass!555", confirmed=True, display_name="NoRow Op")
        _, new_inc = self._seed_device_and_incident(new_user["id"], "NoRow-Box")
        c_new = app.test_client()
        self._login(c_new, "norow@example.com", "StrongPass!555")
        r_pdf_nr = c_new.get(f"/api/cloud/incidents/{new_inc}/report.pdf", base_url="https://blackbox.example.com")
        self.assertEqual(r_pdf_nr.status_code, 403)
        self.assertEqual(r_pdf_nr.get_json()["error_code"], "FEATURE_LOCKED")


if __name__ == "__main__":
    unittest.main()
