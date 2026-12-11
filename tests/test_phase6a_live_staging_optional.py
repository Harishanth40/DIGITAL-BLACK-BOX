r"""
Optional LIVE STAGING Supabase Phase 6A Real Database & Edge Function Security Suite.

SKIPPED BY DEFAULT so routine automated tests never contact any hosted database.
STRICTLY LOCKED TO THE ISOLATED STAGING PROJECT:
    https://dxmzehfxadzetlhwidoc.supabase.co

Hard safety guards:
- NEVER reads `.env` or `SUPABASE_URL`.
- NEVER modifies `data/device_credentials.json` or production Supabase.
- REFUSES to run unless `RUN_LIVE_PHASE6A_STAGING_TESTS=1` AND
  `STAGING_SUPABASE_URL` matches `https://dxmzehfxadzetlhwidoc.supabase.co`.
- Uses disposable test devices only and revokes/cleans them up in `finally`.

Prerequisites on staging (`dxmzehfxadzetlhwidoc`):
1. Run `staging_phase2_setup.sql` in Staging SQL Editor.
2. Create dummy Account A (pre-Phase 6A beta user) in Staging Auth.
3. Run `staging_phase6a_setup.sql` in Staging SQL Editor.
4. Create dummy Account B (post-Phase 6A free user) in Staging Auth.
5. Deploy `ingest-telemetry`, `pair-device`, and `device-manage` to staging.

Run explicitly in Windows PowerShell:
    $env:RUN_LIVE_PHASE6A_STAGING_TESTS = "1"
    $env:STAGING_SUPABASE_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
    $env:STAGING_SUPABASE_PUBLISHABLE_KEY = "<staging-publishable-or-anon-key>"
    $env:STAGING_BETA_EMAIL = "beta-staging-a@example.com"
    $env:STAGING_BETA_PASSWORD = "<strong-password>"
    $env:STAGING_FREE_EMAIL = "free-staging-b@example.com"
    $env:STAGING_FREE_PASSWORD = "<strong-password>"
    # Optional (enables Test 4: non-destructive downgrade + upgrade visibility restore):
    # Supports new opaque `sb_secret_*` key (e.g., phase6b_staging) via STAGING_SUPABASE_SECRET_KEY
    # or backward-compatible STAGING_SUPABASE_SERVICE_ROLE_KEY.
    $env:STAGING_SUPABASE_SECRET_KEY = "<staging-sb_secret-key>"
    .\.venv\Scripts\python.exe -m unittest tests.test_phase6a_live_staging_optional -v
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import re
import time
import unittest
import urllib.parse
import uuid

import app as app_module
from cloud.config import CloudConfig
from cloud.security import SlidingWindowRateLimiter
from cloud.supabase_client import (
    SupabaseClient,
    SupabaseError,
    default_http_transport,
    is_opaque_supabase_key,
)

EXPECTED_STAGING_URL = "https://dxmzehfxadzetlhwidoc.supabase.co"
RUN_LIVE_STAGING = os.environ.get("RUN_LIVE_PHASE6A_STAGING_TESTS", "0").strip() == "1"
STRONG_EPHEMERAL_SECRET = "9876543210fedcba9876543210fedcba9876543210fedcba9876543210fedcba"


def _iso_utc(epoch_sec: float) -> str:
    return datetime.fromtimestamp(epoch_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@unittest.skipUnless(
    RUN_LIVE_STAGING,
    "Live STAGING Phase 6A security tests are skipped by default (set RUN_LIVE_PHASE6A_STAGING_TESTS=1).",
)
class TestPhase6ALiveStagingSecurity(unittest.TestCase):
    def setUp(self):
        self.staging_url = os.environ.get("STAGING_SUPABASE_URL", "").strip().rstrip("/")
        self.publishable_key = os.environ.get("STAGING_SUPABASE_PUBLISHABLE_KEY", "").strip()
        self.secret_key = (
            os.environ.get("STAGING_SUPABASE_SECRET_KEY", "").strip()
            or os.environ.get("STAGING_SUPABASE_SERVICE_ROLE_KEY", "").strip()
        )
        self.beta_email = os.environ.get("STAGING_BETA_EMAIL", "").strip()
        self.beta_password = os.environ.get("STAGING_BETA_PASSWORD", "")
        self.free_email = os.environ.get("STAGING_FREE_EMAIL", "").strip()
        self.free_password = os.environ.get("STAGING_FREE_PASSWORD", "")

        # Hard production protection guard: refuse any URL other than the approved staging host!
        if self.staging_url != EXPECTED_STAGING_URL:
            self.fail(
                f"SAFETY ABORT: STAGING_SUPABASE_URL must equal {EXPECTED_STAGING_URL!r}, "
                f"got {self.staging_url!r}. Production execution is forbidden."
            )
        if not (self.publishable_key and self.beta_email and self.beta_password and self.free_email and self.free_password):
            self.skipTest(
                "Set STAGING_SUPABASE_PUBLISHABLE_KEY, STAGING_BETA_EMAIL/PASSWORD, "
                "and STAGING_FREE_EMAIL/PASSWORD to run live staging tests."
            )

        self.cfg = CloudConfig(
            supabase_url=self.staging_url,
            supabase_publishable_key=self.publishable_key,
            app_base_url="https://staging-local.example.com",
            app_mode="cloud_public",
            force_https=False,
            public_signup_enabled=False,
            billing_enforcement_mode="enforce",
        )
        self.client = SupabaseClient(self.cfg)
        self.sess_beta = self.client.sign_in_with_password(self.beta_email, self.beta_password)
        self.sess_free = self.client.sign_in_with_password(self.free_email, self.free_password)
        self.tok_beta = self.sess_beta["access_token"]
        self.uid_beta = self.sess_beta["user"]["id"]
        self.tok_free = self.sess_free["access_token"]
        self.uid_free = self.sess_free["user"]["id"]

        self._cleanup_incidents = []  # list of (access_token, incident_uuid)
        self._cleanup_devices = []  # list of (access_token, device_uuid)
        self._cleanup_sub_restores = []  # list of original subscription snapshots
        self.addCleanup(self._run_guaranteed_cleanup)

    def _run_guaranteed_cleanup(self):
        # 1. Restore any modified staging subscriptions back to exact original state first
        for orig in reversed(self._cleanup_sub_restores):
            if not self.secret_key:
                continue
            try:
                self._admin_rest(
                    "POST",
                    "/rest/v1/rpc/set_user_subscription_admin",
                    payload={
                        "p_owner_id": orig["owner_id"],
                        "p_plan_code": orig["plan_code"],
                        "p_status": orig["status"],
                        "p_beta_grandfathered": bool(orig.get("beta_grandfathered", False)),
                        "p_billing_provider": orig.get("billing_provider") or "NONE",
                        "p_actor_type": "ADMIN",
                        "p_actor_id": "staging-security-test-cleanup",
                        "p_reason": "Guaranteed restore of original staging subscription state",
                    },
                )
            except Exception:
                pass

        # 2. Delete disposable test incidents (cascades events + snapshots)
        for token, inc_uuid in reversed(self._cleanup_incidents):
            try:
                self._raw_rest("DELETE", f"/rest/v1/incidents?id=eq.{inc_uuid}", bearer_token=token)
            except Exception:
                pass

        # 3. Delete disposable telemetry batches (visible to owner) and revoke all disposable devices
        for token, dev_uuid in reversed(self._cleanup_devices):
            try:
                self._raw_rest(
                    "DELETE",
                    f"/rest/v1/telemetry_batches?device_id=eq.{dev_uuid}",
                    bearer_token=token,
                )
            except Exception:
                pass
            try:
                self.client.revoke_device(token, dev_uuid, reason="Staging test automated cleanup")
            except Exception:
                pass

    @staticmethod
    def _sanitize_diag(body) -> str:
        """
        Formats safe diagnostic error details from HTTP/PostgREST responses
        without ever exposing JWTs, API keys, passwords, or device secrets.
        """
        redacted_tokens = ("token", "secret", "password", "apikey", "authorization", "key", "jwt")

        def _scrub(obj):
            if isinstance(obj, dict):
                clean = {}
                for k, v in obj.items():
                    kl = str(k).lower()
                    if any(tok in kl for tok in redacted_tokens) and kl not in ("error_code", "idempotency_key"):
                        clean[k] = "[REDACTED]"
                    else:
                        clean[k] = _scrub(v)
                return clean
            if isinstance(obj, list):
                return [_scrub(x) for x in obj[:5]]
            text = str(obj)
            if len(text) > 240:
                return text[:240] + "..."
            return text

        try:
            return json.dumps(_scrub(body), ensure_ascii=True)
        except (TypeError, ValueError):
            return "[unserializable response]"

    def _raw_rest(
        self,
        method: str,
        path_and_query: str,
        *,
        bearer_token: str = "",
        api_key: str = "",
        payload=None,
        extra_headers=None,
    ):
        url = f"{self.staging_url}{path_and_query}"
        headers = {
            "apikey": api_key or self.publishable_key,
            "Accept": "application/json",
        }
        if bearer_token and not is_opaque_supabase_key(bearer_token):
            headers["Authorization"] = f"Bearer {bearer_token}"
        body_bytes = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload).encode("utf-8")
        if extra_headers:
            headers.update(extra_headers)
        status, _, raw = default_http_transport(method, url, headers, body_bytes, 20.0)
        try:
            data = json.loads(raw.decode("utf-8")) if raw else None
        except ValueError:
            data = raw.decode("utf-8", errors="replace")
        return status, data

    def _admin_rest(self, method: str, path_and_query: str, *, payload=None):
        """
        Calls PostgREST with the configured staging secret key.
        Opaque `sb_secret_*` keys use ONLY the `apikey` header (never Authorization Bearer);
        legacy JWT service_role keys include Authorization Bearer for backward compatibility.
        """
        return self._raw_rest(
            method,
            path_and_query,
            bearer_token="" if is_opaque_supabase_key(self.secret_key) else self.secret_key,
            api_key=self.secret_key,
            payload=payload,
        )

    def _pair_disposable_device(self, access_token: str, label: str):
        pc = self.client.create_pairing_code(access_token, label=label, ttl_minutes=5)
        agent_dev_id = f"bb-stg-{uuid.uuid4().hex[:14]}"
        paired = self.client.pair_device(
            pairing_code=pc["pairing_code"],
            identity={
                "device_id": agent_dev_id,
                "hostname_hash": "0123456789abcdef",
                "os_family": "Windows",
                "os_release": "11",
                "architecture": "AMD64",
                "cpu_count": 8,
            },
            label=label,
        )
        self.assertEqual(
            paired.get("ingest_url"),
            self.cfg.ingest_endpoint,
            "Paired device must point exclusively to the staging ingest-telemetry endpoint.",
        )
        self._cleanup_devices.append((access_token, paired["device_uuid"]))
        return paired["device_uuid"], paired["device_secret"], paired["ingest_url"], agent_dev_id

    def _ingest_real_batch_and_incident(
        self,
        ingest_url: str,
        device_secret: str,
        *,
        include_old_batch: bool = True,
    ):
        now_sec = time.time()
        items = [
            {
                "idempotency_key": f"stg-tel-recent-{uuid.uuid4().hex[:12]}",
                "payload_type": "TELEMETRY_BATCH",
                "payload": {
                    "data": {
                        "window_start": now_sec - 180,
                        "window_end": now_sec - 120,
                        "sample_count": 60,
                        "cpu_avg": 28.5,
                        "cpu_max": 44.0,
                        "memory_avg": 51.0,
                        "memory_max": 53.0,
                        "disk_avg": 42.0,
                        "disk_max": 42.0,
                        "net_sent_bytes": 4096,
                        "net_recv_bytes": 8192,
                    }
                },
            }
        ]
        old_key = None
        if include_old_batch:
            old_key = f"stg-tel-old6d-{uuid.uuid4().hex[:12]}"
            six_days_ago = now_sec - (6 * 86400)
            items.append(
                {
                    "idempotency_key": old_key,
                    "payload_type": "TELEMETRY_BATCH",
                    "payload": {
                        "data": {
                            "window_start": six_days_ago - 60,
                            "window_end": six_days_ago,
                            "sample_count": 60,
                            "cpu_avg": 19.0,
                            "cpu_max": 31.0,
                            "memory_avg": 48.0,
                            "memory_max": 50.0,
                            "disk_avg": 42.0,
                            "disk_max": 42.0,
                            "net_sent_bytes": 2048,
                            "net_recv_bytes": 4096,
                        }
                    },
                }
            )
        local_inc_id = f"INC-STG-{uuid.uuid4().hex[:8].upper()}"
        items.append(
            {
                "idempotency_key": f"stg-inc-{uuid.uuid4().hex[:12]}",
                "payload_type": "INCIDENT",
                "payload": {
                    "data": {
                        "id": local_inc_id,
                        "timestamp": now_sec - 30,
                        "title": "Staging Sustained CPU Spike Verification",
                        "severity": "WARN",
                        "category": "RESOURCE",
                        "summary": "Disposable staging incident for Phase 6A RLS verification.",
                        "verification_status": "SUSPECTED",
                        "classification": "RESOURCE_ANOMALY",
                        "incident_type": "CPU_ANOMALY",
                        "fingerprint": f"stg-fp-{uuid.uuid4().hex[:8]}",
                        "metrics_snapshot": {
                            "window_seconds": 300,
                            "sample_count": 3,
                            "cpu_peak": 91.5,
                            "memory_peak": 64.0,
                            "disk_peak": 42.0,
                            "duration_seconds": 15,
                            "history": [
                                {"timestamp": now_sec - 45, "offset_seconds": -15, "cpu_percent": 87.0, "memory_percent": 63.0, "disk_percent": 42.0, "net_sent": 512, "net_recv": 1024, "processes": []},
                                {"timestamp": now_sec - 38, "offset_seconds": -8, "cpu_percent": 91.5, "memory_percent": 64.0, "disk_percent": 42.0, "net_sent": 512, "net_recv": 1024, "processes": []},
                                {"timestamp": now_sec - 30, "offset_seconds": 0, "cpu_percent": 89.0, "memory_percent": 64.0, "disk_percent": 42.0, "net_sent": 512, "net_recv": 1024, "processes": []},
                            ],
                        },
                        "timeline": [
                            {"offset": -15, "timestamp": "00:00:00", "category": "RESOURCE", "severity": "WARN", "event": "Staging CPU spike observed"}
                        ],
                    }
                },
            }
        )
        status, _, res = self.client.ingest_batch(
            ingest_url=ingest_url,
            device_secret=device_secret,
            items=items,
        )
        self.assertEqual(status, 200, f"Staging ingest_batch failed (HTTP {status}): {res}")
        self.assertEqual(res.get("rejected"), [], f"Staging ingest rejected items: {res}")
        self.assertEqual(len(res.get("acknowledged_keys") or []), len(items))
        return local_inc_id, old_key

    def _flask_login(self, test_client, email: str, password: str):
        html = test_client.get("/auth/login", base_url="https://staging-local.example.com").get_data(as_text=True)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(m)
        res = test_client.post(
            "/auth/login",
            data={"csrf_token": m.group(1), "email": email, "password": password},
            base_url="https://staging-local.example.com",
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)

    def test_01_beta_grandfathering_new_user_free_and_rls_isolation(self):
        # 1. Verify Account A (pre-Phase 6A) received BETA_GRANDFATHERED PRO access
        sub_beta = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertIsNotNone(sub_beta, "Pre-Phase 6A beta user must have a backfilled user_subscriptions row")
        self.assertEqual(sub_beta["plan_code"], "PRO")
        self.assertEqual(sub_beta["status"], "BETA_GRANDFATHERED")
        self.assertTrue(sub_beta["beta_grandfathered"])
        beta_logs = self.client.list_subscription_audit_logs(self.tok_beta, limit=25)
        self.assertTrue(
            any(lg.get("action") == "BETA_GRANDFATHER_BACKFILL" for lg in beta_logs),
            f"Expected BETA_GRANDFATHER_BACKFILL audit record; got {beta_logs}",
        )

        # 2. Verify Account B (post-Phase 6A) automatically defaulted to FREE / ACTIVE
        sub_free = self.client.get_user_subscription(self.tok_free, self.uid_free)
        self.assertIsNotNone(sub_free, "Post-Phase 6A new user must automatically receive a FREE row via handle_new_auth_user")
        self.assertEqual(sub_free["plan_code"], "FREE")
        self.assertEqual(sub_free["status"], "ACTIVE")
        self.assertFalse(sub_free["beta_grandfathered"])

        # 3. Verify `anon` has ZERO access to all 4 subscription tables
        for tbl in (
            "subscription_plans",
            "user_subscriptions",
            "subscription_entitlement_overrides",
            "subscription_audit_logs",
        ):
            st, _ = self._raw_rest("GET", f"/rest/v1/{tbl}?limit=1")
            self.assertIn(st, (401, 403), f"anon must be denied on {tbl}, got HTTP {st}")

        # 4. Cross-account isolation: Account B cannot read Account A's subscription or audit logs
        st_sub, rows_sub = self._raw_rest(
            "GET",
            f"/rest/v1/user_subscriptions?owner_id=eq.{self.uid_beta}&select=owner_id,plan_code,status",
            bearer_token=self.tok_free,
        )
        self.assertEqual(st_sub, 200)
        self.assertEqual(rows_sub, [])

        st_aud, rows_aud = self._raw_rest(
            "GET",
            f"/rest/v1/subscription_audit_logs?owner_id=eq.{self.uid_beta}&select=id,owner_id,action",
            bearer_token=self.tok_free,
        )
        self.assertEqual(st_aud, 200)
        self.assertEqual(rows_aud, [])

        # 5. Customer self-upgrade / tampering via direct PostgREST MUST fail with 401/403
        st_patch, _ = self._raw_rest(
            "PATCH",
            f"/rest/v1/user_subscriptions?owner_id=eq.{self.uid_free}",
            bearer_token=self.tok_free,
            payload={"plan_code": "BUSINESS", "status": "ACTIVE"},
        )
        self.assertIn(st_patch, (401, 403), f"Self-upgrade PATCH must be rejected, got HTTP {st_patch}")

        st_ins, _ = self._raw_rest(
            "POST",
            "/rest/v1/subscription_entitlement_overrides",
            bearer_token=self.tok_free,
            payload={"owner_id": self.uid_free, "max_active_devices": 999, "cloud_time_machine_enabled": True},
        )
        self.assertIn(st_ins, (401, 403), f"Override INSERT must be rejected, got HTTP {st_ins}")

        st_del, _ = self._raw_rest(
            "DELETE",
            f"/rest/v1/subscription_audit_logs?owner_id=eq.{self.uid_free}",
            bearer_token=self.tok_free,
        )
        self.assertIn(st_del, (401, 403), f"Audit DELETE must be rejected, got HTTP {st_del}")

        # 6. Payment provider IDs excluded from authenticated SELECT grant
        st_col, _ = self._raw_rest(
            "GET",
            f"/rest/v1/user_subscriptions?owner_id=eq.{self.uid_free}&select=external_customer_id",
            bearer_token=self.tok_free,
        )
        self.assertIn(st_col, (401, 403), f"external_customer_id must not be readable by authenticated, got HTTP {st_col}")

        # 7. Customers cannot invoke admin RPC directly via PostgREST
        st_rpc, _ = self._raw_rest(
            "POST",
            "/rest/v1/rpc/set_user_subscription_admin",
            bearer_token=self.tok_free,
            payload={"p_owner_id": self.uid_free, "p_plan_code": "BUSINESS"},
        )
        self.assertIn(st_rpc, (401, 403), f"set_user_subscription_admin must not be callable by authenticated, got HTTP {st_rpc}")

    def test_02_direct_api_bypass_protection(self):
        # Capture original display_name so repeated runs remain clean & idempotent
        orig_prof = self.client.get_profile(self.tok_free, self.uid_free) or {}
        orig_display_name = str(orig_prof.get("display_name") or "")

        # 1. FREE user cannot tamper with profiles.retention_days via direct PostgREST
        st_ret, _ = self._raw_rest(
            "PATCH",
            f"/rest/v1/profiles?id=eq.{self.uid_free}",
            bearer_token=self.tok_free,
            payload={"retention_days": 90, "incident_retention_days": 365},
        )
        self.assertIn(st_ret, (401, 403), f"Direct profiles.retention_days PATCH must fail, got HTTP {st_ret}")

        # Updating display_name remains allowed (and restored in cleanup)
        st_name, _ = self._raw_rest(
            "PATCH",
            f"/rest/v1/profiles?id=eq.{self.uid_free}",
            bearer_token=self.tok_free,
            payload={"display_name": "Staging Free User"},
        )
        self.assertIn(st_name, (200, 204))
        self.addCleanup(
            lambda: self._raw_rest(
                "PATCH",
                f"/rest/v1/profiles?id=eq.{self.uid_free}",
                bearer_token=self.tok_free,
                payload={"display_name": orig_display_name},
            )
        )

        # 2. Seed disposable FREE device with recent batch, 6-day-old batch, and real incident+snapshot
        free_dev_uuid, free_secret, free_ingest_url, _ = self._pair_disposable_device(
            self.tok_free, "Staging-Free-BypassTest"
        )
        free_local_inc, old_key = self._ingest_real_batch_and_incident(
            free_ingest_url, free_secret, include_old_batch=True
        )

        # Locate incident UUID via authenticated GET /rest/v1/incidents (summary allowed on FREE)
        st_i, inc_rows = self._raw_rest(
            "GET",
            f"/rest/v1/incidents?local_incident_id=eq.{urllib.parse.quote(free_local_inc)}&select=id,title",
            bearer_token=self.tok_free,
        )
        self.assertEqual(st_i, 200, f"GET /rest/v1/incidents failed: {self._sanitize_diag(inc_rows)}")
        self.assertEqual(len(inc_rows), 1, f"Expected 1 incident row: {self._sanitize_diag(inc_rows)}")
        free_inc_uuid = inc_rows[0]["id"]
        self._cleanup_incidents.append((self.tok_free, free_inc_uuid))

        # Direct PostgREST incident_snapshots MUST return [] on FREE (Time Machine RLS block!)
        st_s, snap_rows = self._raw_rest(
            "GET",
            f"/rest/v1/incident_snapshots?incident_id=eq.{free_inc_uuid}&select=incident_id,sample_count",
            bearer_token=self.tok_free,
        )
        self.assertEqual(st_s, 200, f"GET /rest/v1/incident_snapshots (FREE) failed: {self._sanitize_diag(snap_rows)}")
        self.assertEqual(snap_rows, [], "FREE user must NOT be able to read incident_snapshots directly via PostgREST!")

        # Direct PostgREST telemetry_batches MUST hide the 6-day-old batch (outside 3d FREE window!)
        st_t, tel_rows = self._raw_rest(
            "GET",
            f"/rest/v1/telemetry_batches?device_id=eq.{free_dev_uuid}&select=idempotency_key",
            bearer_token=self.tok_free,
        )
        self.assertEqual(
            st_t,
            200,
            f"GET /rest/v1/telemetry_batches (FREE, device={free_dev_uuid}) failed: {self._sanitize_diag(tel_rows)}",
        )
        visible_keys = {r["idempotency_key"] for r in tel_rows}
        self.assertEqual(len(visible_keys), 1, f"Expected only recent batch within 3d window; got {visible_keys}")
        self.assertNotIn(old_key, visible_keys)

        # Flask PDF & JSON endpoints also enforce 403 FEATURE_LOCKED on FREE
        flask_app = app_module.create_app(
            cloud_client=self.client,
            app_mode="cloud_public",
            secret_key=STRONG_EPHEMERAL_SECRET,
            rate_limiter=SlidingWindowRateLimiter(enabled=False),
        )
        c_free = flask_app.test_client()
        self._flask_login(c_free, self.free_email, self.free_password)
        r_pdf = c_free.get(f"/api/cloud/incidents/{free_inc_uuid}/report.pdf", base_url="https://staging-local.example.com")
        self.assertEqual(r_pdf.status_code, 403, f"FREE PDF report expected 403: {self._sanitize_diag(r_pdf.get_json(silent=True))}")
        self.assertEqual(r_pdf.get_json()["error_code"], "FEATURE_LOCKED")
        r_json = c_free.get(f"/api/cloud/incidents/{free_inc_uuid}/report.json", base_url="https://staging-local.example.com")
        self.assertEqual(r_json.status_code, 403, f"FREE JSON report expected 403: {self._sanitize_diag(r_json.get_json(silent=True))}")
        self.assertEqual(r_json.get_json()["error_code"], "FEATURE_LOCKED")

        # 3. Verify BETA_GRANDFATHERED PRO user retains direct snapshot visibility + PDF/JSON export
        _, beta_secret, beta_ingest_url, _ = self._pair_disposable_device(
            self.tok_beta, "Staging-Beta-BypassTest"
        )
        beta_local_inc, _ = self._ingest_real_batch_and_incident(
            beta_ingest_url, beta_secret, include_old_batch=False
        )
        st_bi, b_inc_rows = self._raw_rest(
            "GET",
            f"/rest/v1/incidents?local_incident_id=eq.{urllib.parse.quote(beta_local_inc)}&select=id",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_bi, 200, f"GET /rest/v1/incidents (BETA) failed: {self._sanitize_diag(b_inc_rows)}")
        self.assertEqual(len(b_inc_rows), 1)
        beta_inc_uuid = b_inc_rows[0]["id"]
        self._cleanup_incidents.append((self.tok_beta, beta_inc_uuid))

        st_bs, b_snap_rows = self._raw_rest(
            "GET",
            f"/rest/v1/incident_snapshots?incident_id=eq.{beta_inc_uuid}&select=incident_id,sample_count",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_bs, 200, f"GET /rest/v1/incident_snapshots (BETA) failed: {self._sanitize_diag(b_snap_rows)}")
        self.assertEqual(len(b_snap_rows), 1)

        c_beta = flask_app.test_client()
        self._flask_login(c_beta, self.beta_email, self.beta_password)
        r_bpdf = c_beta.get(f"/api/cloud/incidents/{beta_inc_uuid}/report.pdf", base_url="https://staging-local.example.com")
        self.assertEqual(r_bpdf.status_code, 200, f"BETA PDF report failed: HTTP {r_bpdf.status_code}")
        self.assertTrue(r_bpdf.data.startswith(b"%PDF-1.4\n"))
        r_bjson = c_beta.get(f"/api/cloud/incidents/{beta_inc_uuid}/report.json", base_url="https://staging-local.example.com")
        self.assertEqual(r_bjson.status_code, 200, f"BETA JSON report failed: HTTP {r_bjson.status_code}")

    def test_03_concurrent_device_enrollment_strictly_enforces_free_quota(self):
        # Ensure FREE user starts with 0 ACTIVE devices
        existing_active = [
            d for d in self.client.list_devices(self.tok_free) if str(d.get("status")).upper() == "ACTIVE"
        ]
        if existing_active:
            self.fail(
                f"Staging FREE account must have 0 ACTIVE devices before running concurrent race test; "
                f"found {len(existing_active)} active device(s)."
            )

        # Issue 3 valid single-use pairing codes while active_device_count == 0
        codes = []
        for idx in range(3):
            pc = self.client.create_pairing_code(self.tok_free, label=f"Race-Node-{idx}", ttl_minutes=5)
            codes.append((pc["pairing_code"], f"bb-stg-race-{idx}-{uuid.uuid4().hex[:10]}"))

        def _race_pair(pair_args):
            code, dev_id = pair_args
            try:
                res = self.client.pair_device(
                    pairing_code=code,
                    identity={
                        "device_id": dev_id,
                        "hostname_hash": "fedcba9876543210",
                        "os_family": "Windows",
                        "os_release": "11",
                        "architecture": "AMD64",
                        "cpu_count": 4,
                    },
                    label=dev_id,
                )
                return ("OK", res["device_uuid"], None)
            except SupabaseError as exc:
                return ("ERR", exc.status_code, exc.error_code or exc.message)

        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(_race_pair, codes))

        wins = [r for r in results if r[0] == "OK"]
        for r in wins:
            self._cleanup_devices.append((self.tok_free, r[1]))

        quota_rejects = [
            r for r in results if r[0] == "ERR" and r[1] == 403 and "QUOTA" in str(r[2]).upper()
        ]

        self.assertEqual(len(wins), 1, f"Strictly 1 concurrent enrollment may win on FREE plan; got {results}")
        self.assertEqual(len(quota_rejects), 2, f"Expected 2 DEVICE_QUOTA_EXCEEDED rejections; got {results}")

        active_after = [
            d for d in self.client.list_devices(self.tok_free) if str(d.get("status")).upper() == "ACTIVE"
        ]
        self.assertEqual(len(active_after), 1)

        # Subsequent pairing code generation on FREE (now 1/1) MUST return 403 DEVICE_QUOTA_EXCEEDED
        with self.assertRaises(SupabaseError) as ctx:
            self.client.create_pairing_code(self.tok_free, label="Blocked-Second-Device", ttl_minutes=5)
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.error_code, "DEVICE_QUOTA_EXCEEDED")

    def test_04_non_destructive_downgrade_preserves_data_and_restores_on_upgrade(self):
        if not self.secret_key:
            self.skipTest(
                "Set STAGING_SUPABASE_SECRET_KEY (or legacy STAGING_SUPABASE_SERVICE_ROLE_KEY) in your PowerShell session "
                "to verify admin downgrade -> zero silent deletion -> upgrade visibility restoration."
            )

        # Snapshot Account A's exact original subscription state BEFORE any mutation
        orig_sub = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertIsNotNone(orig_sub, "Staging beta account must have an existing subscription row.")
        orig_snapshot = {
            "owner_id": self.uid_beta,
            "plan_code": orig_sub["plan_code"],
            "status": orig_sub["status"],
            "beta_grandfathered": bool(orig_sub.get("beta_grandfathered", False)),
            "billing_provider": orig_sub.get("billing_provider") or "BETA_COMPLIMENTARY",
        }

        # 1. On PRO / BETA_GRANDFATHERED account, enroll 2 active devices + ingest 6d batch + incident+snapshot
        dev1, sec1, ingest_url_1, _ = self._pair_disposable_device(self.tok_beta, "Staging-Downgrade-Node-1")
        dev2, _, _, _ = self._pair_disposable_device(self.tok_beta, "Staging-Downgrade-Node-2")
        local_inc, old_key = self._ingest_real_batch_and_incident(
            ingest_url_1, sec1, include_old_batch=True
        )

        st_i, inc_rows = self._raw_rest(
            "GET",
            f"/rest/v1/incidents?local_incident_id=eq.{urllib.parse.quote(local_inc)}&select=id",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_i, 200)
        self.assertEqual(len(inc_rows), 1)
        inc_uuid = inc_rows[0]["id"]
        self._cleanup_incidents.append((self.tok_beta, inc_uuid))

        # 2. Downgrade Account A from PRO -> FREE via secret-key RPC (register guaranteed restore first!)
        self._cleanup_sub_restores.append(orig_snapshot)
        st_down, down_body = self._admin_rest(
            "POST",
            "/rest/v1/rpc/set_user_subscription_admin",
            payload={
                "p_owner_id": self.uid_beta,
                "p_plan_code": "FREE",
                "p_status": "ACTIVE",
                "p_beta_grandfathered": False,
                "p_billing_provider": "NONE",
                "p_actor_type": "ADMIN",
                "p_actor_id": "staging-security-test",
                "p_reason": "Verify non-destructive downgrade on staging",
            },
        )
        self.assertEqual(
            st_down,
            200,
            f"RPC set_user_subscription_admin (downgrade -> FREE) failed: {self._sanitize_diag(down_body)}",
        )

        # 3. Verify ZERO silent deletion: both active devices, old batch, incident & snapshot STILL exist!
        active_devs = [
            d for d in self.client.list_devices(self.tok_beta)
            if d["id"] in (dev1, dev2) and str(d.get("status")).upper() == "ACTIVE"
        ]
        self.assertEqual(len(active_devs), 2, "Downgrade MUST NOT revoke or delete existing active devices!")

        st_srv_snap, srv_snaps = self._admin_rest(
            "GET",
            f"/rest/v1/incident_snapshots?incident_id=eq.{inc_uuid}&select=incident_id",
        )
        self.assertEqual(st_srv_snap, 200, f"admin secret snapshot check failed: {self._sanitize_diag(srv_snaps)}")
        self.assertEqual(len(srv_snaps), 1, "Downgrade MUST NOT delete incident_snapshots rows!")

        st_srv_old, srv_old = self._admin_rest(
            "GET",
            f"/rest/v1/telemetry_batches?device_id=eq.{dev1}&idempotency_key=eq.{urllib.parse.quote(old_key)}&select=id",
        )
        self.assertEqual(st_srv_old, 200, f"admin secret old telemetry check failed: {self._sanitize_diag(srv_old)}")
        self.assertEqual(len(srv_old), 1, "Downgrade MUST NOT delete older telemetry_batches rows!")

        # 4. While downgraded to FREE: Time Machine snapshot hidden, 6d batch hidden, new pairing blocked
        st_usr_snap, usr_snaps = self._raw_rest(
            "GET",
            f"/rest/v1/incident_snapshots?incident_id=eq.{inc_uuid}&select=incident_id",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_usr_snap, 200, f"Downgraded snapshot RLS check failed: {self._sanitize_diag(usr_snaps)}")
        self.assertEqual(usr_snaps, [])

        st_usr_tel, usr_tels = self._raw_rest(
            "GET",
            f"/rest/v1/telemetry_batches?device_id=eq.{dev1}&select=idempotency_key",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_usr_tel, 200, f"Downgraded telemetry RLS check failed: {self._sanitize_diag(usr_tels)}")
        self.assertNotIn(old_key, {r["idempotency_key"] for r in usr_tels})

        with self.assertRaises(SupabaseError) as ctx:
            self.client.create_pairing_code(self.tok_beta, label="OverQuota-Blocked", ttl_minutes=5)
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.error_code, "DEVICE_QUOTA_EXCEEDED")

        # 5. Restore Account A back to exact original subscription state -> preserved data becomes visible again!
        st_up, up_body = self._admin_rest(
            "POST",
            "/rest/v1/rpc/set_user_subscription_admin",
            payload={
                "p_owner_id": orig_snapshot["owner_id"],
                "p_plan_code": orig_snapshot["plan_code"],
                "p_status": orig_snapshot["status"],
                "p_beta_grandfathered": orig_snapshot["beta_grandfathered"],
                "p_billing_provider": orig_snapshot["billing_provider"],
                "p_actor_type": "ADMIN",
                "p_actor_id": "staging-security-test",
                "p_reason": "Restore staging beta user after downgrade verification",
            },
        )
        self.assertEqual(
            st_up,
            200,
            f"RPC set_user_subscription_admin (restore) failed: {self._sanitize_diag(up_body)}",
        )
        self._cleanup_sub_restores.pop()  # Already restored cleanly

        st_restored_snap, restored_snaps = self._raw_rest(
            "GET",
            f"/rest/v1/incident_snapshots?incident_id=eq.{inc_uuid}&select=incident_id",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_restored_snap, 200, f"Restored snapshot check failed: {self._sanitize_diag(restored_snaps)}")
        self.assertEqual(len(restored_snaps), 1, "Preserved snapshot must immediately reappear on upgrade!")

        st_restored_tel, restored_tels = self._raw_rest(
            "GET",
            f"/rest/v1/telemetry_batches?device_id=eq.{dev1}&select=idempotency_key",
            bearer_token=self.tok_beta,
        )
        self.assertEqual(st_restored_tel, 200, f"Restored telemetry check failed: {self._sanitize_diag(restored_tels)}")
        self.assertIn(old_key, {r["idempotency_key"] for r in restored_tels})

        # Verify restored subscription state matches exact pre-test state
        restored_sub = self.client.get_user_subscription(self.tok_beta, self.uid_beta)
        self.assertEqual(restored_sub["plan_code"], orig_snapshot["plan_code"])
        self.assertEqual(restored_sub["status"], orig_snapshot["status"])
        self.assertEqual(bool(restored_sub["beta_grandfathered"]), orig_snapshot["beta_grandfathered"])


if __name__ == "__main__":
    unittest.main()
