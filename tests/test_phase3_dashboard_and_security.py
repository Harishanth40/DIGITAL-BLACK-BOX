"""
Phase 3 Automated Tests (MOCKED Supabase Auth, RLS PostgREST, & Edge Functions + REAL Flask App).
Tests multi-page Cloud Dashboard UI routes, Fleet Overview status separation, Device Management
(search, filter, detail, secure rename), Live Telemetry ranges/downsampling/freshness/pagination,
Storage & Retention overview, Cross-Account tenant isolation, and secret non-exposure.
"""

import json
import os
import re
import tempfile
import time
import unittest
import urllib.parse
import uuid

import app as app_module
from cloud.config import CloudConfig
from cloud.dashboard import (
    build_fleet_overview,
    classify_device_status,
    classify_telemetry_freshness,
    downsample_telemetry_for_charts,
    epoch_to_iso_utc,
    resolve_time_range,
)
from cloud.supabase_client import SupabaseClient


class MockPhase3SupabaseBackend:
    """Multi-tenant RLS-enforcing mock Supabase backend for Phase 3 dashboard tests."""

    def __init__(self):
        self.users_by_email = {}
        self.tokens = {}
        self.profiles = {}
        self.devices = {}
        self.credentials = []
        self.telemetry_batches = []
        self.incidents = {}
        self.incident_events = {}
        self.incident_snapshots = {}
        self.last_device_patch_payload = None

    def seed_user(self, email, password, display_name="Operator"):
        uid = str(uuid.uuid4())
        user = {
            "id": uid,
            "email": email.lower(),
            "password": password,
            "email_confirmed_at": "2026-12-01T00:00:00Z",
            "user_metadata": {"display_name": display_name},
        }
        self.users_by_email[email.lower()] = user
        self.profiles[uid] = {
            "id": uid,
            "email": email.lower(),
            "display_name": display_name,
            "retention_days": 14,
            "incident_retention_days": 90,
            "max_incidents_per_device": 250,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }
        return user

    def _auth_uid(self, headers):
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        return self.tokens.get(auth[len("Bearer "):].strip())

    def _resp(self, status, data, headers=None):
        h = {"content-type": "application/json"}
        if headers:
            h.update(headers)
        return status, h, json.dumps(data).encode("utf-8")

    def transport(self, method, url, headers, body_bytes, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}

        if not headers.get("apikey"):
            return self._resp(401, {"error": "Missing apikey"})

        # Auth login
        if path == "/auth/v1/token" and method == "POST":
            email = body.get("email", "").lower()
            user = self.users_by_email.get(email)
            if not user or user["password"] != body.get("password"):
                return self._resp(400, {"error_description": "Invalid credentials"})
            tok = f"jwt-{uuid.uuid4().hex}"
            self.tokens[tok] = user["id"]
            return self._resp(
                200,
                {
                    "access_token": tok,
                    "refresh_token": f"ref-{uuid.uuid4().hex}",
                    "expires_in": 3600,
                    "user": {k: v for k, v in user.items() if k != "password"},
                },
            )

        if path == "/auth/v1/logout" and method == "POST":
            return self._resp(204, {})

        # RLS-enforced PostgREST
        if path.startswith("/rest/v1/"):
            uid = self._auth_uid(headers)
            if not uid:
                return self._resp(401, {"message": "JWT required"})

            limit = int((qs.get("limit") or ["100"])[0])
            offset = int((qs.get("offset") or ["0"])[0])

            if path == "/rest/v1/profiles":
                prof = self.profiles.get(uid)
                if method == "PATCH" and prof:
                    if "display_name" in body:
                        prof["display_name"] = body["display_name"]
                    return self._resp(200, [prof])
                return self._resp(200, [prof] if prof else [])

            if path == "/rest/v1/devices":
                rows = [d for d in self.devices.values() if d["owner_id"] == uid]
                id_eq = (qs.get("id") or [""])[0]
                st_eq = (qs.get("status") or [""])[0]
                if id_eq.startswith("eq."):
                    rows = [d for d in rows if d["id"] == id_eq[3:]]
                if st_eq.startswith("eq."):
                    rows = [d for d in rows if d["status"] == st_eq[3:]]

                if method == "PATCH":
                    self.last_device_patch_payload = dict(body)
                    # Enforce Phase 2 DB security: only ACTIVE devices & only `label` allowed
                    if "status" in body or "revoked_at" in body:
                        return self._resp(403, {"message": "Permission denied for status/revoked_at"})
                    active_rows = [d for d in rows if d["status"] == "ACTIVE"]
                    for d in active_rows:
                        if "label" in body:
                            d["label"] = body["label"]
                    return self._resp(200, active_rows)

                total = len(rows)
                sliced = rows[offset : offset + limit]
                return self._resp(200, sliced, {"content-range": f"0-{max(0, len(sliced)-1)}/{total}"})

            if path == "/rest/v1/device_credentials":
                rows = [c for c in self.credentials if c["owner_id"] == uid]
                dev_eq = (qs.get("device_id") or [""])[0]
                if dev_eq.startswith("eq."):
                    rows = [c for c in rows if c["device_id"] == dev_eq[3:]]
                # Never return secret_hash (enforced by column grants in Postgres)
                safe_rows = [{k: v for k, v in c.items() if k != "secret_hash"} for c in rows]
                return self._resp(200, safe_rows)

            if path == "/rest/v1/telemetry_batches":
                rows = [b for b in self.telemetry_batches if b["owner_id"] == uid]
                dev_eq = (qs.get("device_id") or [""])[0]
                if dev_eq.startswith("eq."):
                    rows = [b for b in rows if b["device_id"] == dev_eq[3:]]
                we_gte = (qs.get("window_end") or [""])[0]
                if we_gte.startswith("gte."):
                    cutoff = we_gte[4:]
                    rows = [b for b in rows if b["window_end"] >= cutoff]
                rows.sort(key=lambda b: b["window_end"], reverse=True)
                total = len(rows)
                sliced = rows[offset : offset + limit]
                return self._resp(200, sliced, {"content-range": f"{offset}-{offset + max(0, len(sliced)-1)}/{total}"})

            if path == "/rest/v1/incidents":
                rows = [i for i in self.incidents.values() if i["owner_id"] == uid]
                for field in ("id", "device_id", "severity", "verification_status"):
                    flt = (qs.get(field) or [""])[0]
                    if flt.startswith("eq."):
                        rows = [i for i in rows if i.get(field) == flt[3:]]
                rows.sort(key=lambda i: i["occurred_at"], reverse=True)
                total = len(rows)
                sliced = rows[offset : offset + limit]
                return self._resp(200, sliced, {"content-range": f"{offset}-{offset + max(0, len(sliced)-1)}/{total}"})

            if path == "/rest/v1/incident_events":
                inc_eq = (qs.get("incident_id") or [""])[0]
                target = inc_eq[3:] if inc_eq.startswith("eq.") else ""
                inc = self.incidents.get(target)
                if not inc or inc["owner_id"] != uid:
                    return self._resp(200, [])
                return self._resp(200, self.incident_events.get(target, []))

            if path == "/rest/v1/incident_snapshots":
                inc_eq = (qs.get("incident_id") or [""])[0]
                if inc_eq.startswith("eq."):
                    target = inc_eq[3:]
                    inc = self.incidents.get(target)
                    if not inc or inc["owner_id"] != uid:
                        return self._resp(200, [])
                    snap = self.incident_snapshots.get(target)
                    return self._resp(200, [snap] if snap else [])
                rows = [s for s in self.incident_snapshots.values() if s.get("owner_id") == uid]
                total = len(rows)
                return self._resp(200, rows[:limit], {"content-range": f"0-0/{total}"})

        return self._resp(404, {"error": f"Unhandled mock route: {method} {path}"})


class TestPhase3DashboardAnalytics(unittest.TestCase):
    def test_device_registration_vs_connectivity_and_no_fabricated_metrics(self):
        now = 1796900000.0
        devices = [
            {"id": "d-online", "label": "OnlineNode", "status": "ACTIVE", "last_seen_at": epoch_to_iso_utc(now - 30)},
            {"id": "d-degraded", "label": "DegradedNode", "status": "ACTIVE", "last_seen_at": epoch_to_iso_utc(now - 300)},
            {"id": "d-offline", "label": "OfflineNode", "status": "ACTIVE", "last_seen_at": epoch_to_iso_utc(now - 1800)},
            {"id": "d-new", "label": "NewNode", "status": "ACTIVE", "last_seen_at": None},
            {"id": "d-revoked", "label": "RevokedNode", "status": "REVOKED", "last_seen_at": epoch_to_iso_utc(now - 20)},
        ]

        # Empty telemetry -> fleet_metrics must be unavailable with None values (zero fabrication!)
        ov_empty = build_fleet_overview(devices, recent_batches=[], recent_incidents=[], now_ts=now)
        self.assertEqual(ov_empty["registration_counts"], {"total": 5, "active": 4, "revoked": 1})
        self.assertEqual(ov_empty["connectivity_counts"]["online"], 1)
        self.assertEqual(ov_empty["connectivity_counts"]["degraded"], 1)
        self.assertEqual(ov_empty["connectivity_counts"]["offline"], 2)  # offline_stale + never_seen
        self.assertEqual(ov_empty["connectivity_counts"]["never_seen"], 1)
        self.assertEqual(ov_empty["connectivity_counts"]["revoked"], 1)
        self.assertFalse(ov_empty["fleet_metrics"]["available"])
        self.assertEqual(ov_empty["fleet_metrics"]["freshness"], "UNAVAILABLE")
        self.assertIsNone(ov_empty["fleet_metrics"]["cpu_avg"])

        # Add a real batch for d-online -> fleet_metrics becomes FRESH with real values
        batch = {
            "device_id": "d-online",
            "window_start": epoch_to_iso_utc(now - 90),
            "window_end": epoch_to_iso_utc(now - 30),
            "sample_count": 59,
            "cpu_avg": 24.0, "cpu_max": 48.0,
            "memory_avg": 61.5, "memory_max": 64.0,
            "disk_avg": 42.0, "disk_max": 42.0,
            "net_sent_bytes": 12000, "net_recv_bytes": 48000,
        }
        ov_live = build_fleet_overview(devices, recent_batches=[batch], recent_incidents=[], now_ts=now)
        self.assertTrue(ov_live["fleet_metrics"]["available"])
        self.assertEqual(ov_live["fleet_metrics"]["freshness"], "FRESH")
        self.assertEqual(ov_live["fleet_metrics"]["cpu_avg"], 24.0)
        self.assertEqual(ov_live["fleet_metrics"]["total_samples"], 59)

    def test_time_ranges_downsampling_and_telemetry_freshness(self):
        now = 1796900000.0
        for key in ("1h", "24h", "7d", "retention"):
            tr = resolve_time_range(key, retention_days=14, now_ts=now)
            self.assertEqual(tr["range_key"], key)
            self.assertTrue(tr["since_iso"].endswith("Z"))

        # Freshness classification
        self.assertEqual(classify_telemetry_freshness([], now_ts=now)["status"], "UNAVAILABLE")
        self.assertEqual(
            classify_telemetry_freshness([{"window_end": epoch_to_iso_utc(now - 60)}], now_ts=now)["status"],
            "FRESH",
        )
        self.assertEqual(
            classify_telemetry_freshness([{"window_end": epoch_to_iso_utc(now - 900)}], now_ts=now)["status"],
            "HISTORICAL",
        )

        # Sample-weighted downsampling for 24h range (600s buckets) with an offline gap
        base = 1796800200.0  # Divisible by 600
        batches = [
            {
                "window_start": epoch_to_iso_utc(base),
                "window_end": epoch_to_iso_utc(base + 60),
                "sample_count": 60,
                "cpu_avg": 10.0, "cpu_max": 20.0,
                "memory_avg": 40.0, "memory_max": 45.0,
                "disk_avg": 50.0, "disk_max": 50.0,
                "net_sent_bytes": 1000, "net_recv_bytes": 2000,
            },
            {
                "window_start": epoch_to_iso_utc(base + 60),
                "window_end": epoch_to_iso_utc(base + 120),
                "sample_count": 20,
                "cpu_avg": 50.0, "cpu_max": 70.0,
                "memory_avg": 60.0, "memory_max": 65.0,
                "disk_avg": 50.0, "disk_max": 50.0,
                "net_sent_bytes": 3000, "net_recv_bytes": 4000,
            },
            # 2-hour offline gap -> must NOT invent intermediate buckets
            {
                "window_start": epoch_to_iso_utc(base + 7200),
                "window_end": epoch_to_iso_utc(base + 7260),
                "sample_count": 60,
                "cpu_avg": 30.0, "cpu_max": 40.0,
                "memory_avg": 50.0, "memory_max": 55.0,
                "disk_avg": 51.0, "disk_max": 51.0,
                "net_sent_bytes": 500, "net_recv_bytes": 500,
            },
        ]
        pts = downsample_telemetry_for_charts(batches, bucket_seconds=600)
        self.assertEqual(len(pts), 2)
        # Weighted avg: (10*60 + 50*20) / 80 = 20.0
        self.assertAlmostEqual(pts[0]["cpu_avg"], 20.0, places=1)
        self.assertAlmostEqual(pts[0]["cpu_max"], 70.0, places=1)
        self.assertEqual(pts[0]["sample_count"], 80)


class TestPhase3DashboardWebAndIsolation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase3_web.db")
        self.backend = MockPhase3SupabaseBackend()
        self.cloud_cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="http://127.0.0.1:5000",
            app_mode="local",
            force_https=False,
        )
        self.cloud_client = SupabaseClient(
            config=self.cloud_cfg, transport=self.backend.transport
        )
        self.flask_app = app_module.create_app(
            db_path=self.db_path, cloud_client=self.cloud_client, app_mode="local"
        )

        self.alice = self.backend.seed_user("alice@phase3.test", "AlicePass123!", "Alice Lead")
        self.bob = self.backend.seed_user("bob@phase3.test", "BobPass123!", "Bob Ops")

        now = time.time()
        self.alice_active_dev = str(uuid.uuid4())
        self.alice_revoked_dev = str(uuid.uuid4())
        self.backend.devices[self.alice_active_dev] = {
            "id": self.alice_active_dev,
            "owner_id": self.alice["id"],
            "agent_device_id": "bb-alice-prod-01",
            "label": "Alice-Prod-Win11",
            "hostname_hash": "0123456789abcdef",
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
            "last_seen_at": epoch_to_iso_utc(now - 25),
            "revoked_at": None,
            "created_at": epoch_to_iso_utc(now - 86400),
            "updated_at": epoch_to_iso_utc(now - 25),
        }
        self.backend.devices[self.alice_revoked_dev] = {
            "id": self.alice_revoked_dev,
            "owner_id": self.alice["id"],
            "agent_device_id": "bb-alice-old-02",
            "label": "Alice-Retired-Laptop",
            "hostname_hash": "fedcba9876543210",
            "os_family": "Windows",
            "os_release": "10",
            "architecture": "AMD64",
            "cpu_count": 4,
            "status": "REVOKED",
            "last_seen_at": epoch_to_iso_utc(now - 5000),
            "revoked_at": epoch_to_iso_utc(now - 4000),
            "created_at": epoch_to_iso_utc(now - 172800),
            "updated_at": epoch_to_iso_utc(now - 4000),
        }
        self.backend.credentials.append(
            {
                "id": str(uuid.uuid4()),
                "device_id": self.alice_active_dev,
                "owner_id": self.alice["id"],
                "key_prefix": "dbb_live_11223344",
                "secret_hash": "SUPER_SECRET_HASH_MUST_NEVER_LEAK",
                "status": "ACTIVE",
                "last_used_at": epoch_to_iso_utc(now - 25),
                "revoked_at": None,
                "revoked_reason": None,
                "created_at": epoch_to_iso_utc(now - 86400),
            }
        )
        for i in range(3):
            self.backend.telemetry_batches.append(
                {
                    "id": str(uuid.uuid4()),
                    "owner_id": self.alice["id"],
                    "device_id": self.alice_active_dev,
                    "window_start": epoch_to_iso_utc(now - (i + 1) * 60 - 25),
                    "window_end": epoch_to_iso_utc(now - i * 60 - 25),
                    "sample_count": 58,
                    "cpu_avg": 22.0 + i,
                    "cpu_max": 38.0 + i,
                    "memory_avg": 54.0,
                    "memory_max": 56.0,
                    "disk_avg": 45.0,
                    "disk_max": 45.0,
                    "net_sent_bytes": 4096,
                    "net_recv_bytes": 16384,
                    "received_at": epoch_to_iso_utc(now - i * 60 - 20),
                }
            )
        self.alice_inc_id = str(uuid.uuid4())
        self.backend.incidents[self.alice_inc_id] = {
            "id": self.alice_inc_id,
            "owner_id": self.alice["id"],
            "device_id": self.alice_active_dev,
            "local_incident_id": "INC-20261210-150000-CAFE",
            "occurred_at": epoch_to_iso_utc(now - 120),
            "title": "SUSPECTED SUSTAINED CPU ANOMALY (91.2%)",
            "severity": "WARN",
            "category": "RESOURCE",
            "summary": "CPU stayed above threshold for 20s.",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "SUSTAINED_CPU_ANOMALY",
            "received_at": epoch_to_iso_utc(now - 115),
        }
        self.backend.incident_snapshots[self.alice_inc_id] = {
            "incident_id": self.alice_inc_id,
            "owner_id": self.alice["id"],
            "device_id": self.alice_active_dev,
            "window_seconds": 300,
            "sample_count": 2,
            "cpu_peak": 91.2,
            "memory_peak": 60.0,
            "disk_peak": 45.0,
            "duration_seconds": 60,
            "telemetry_series": [{"offset_seconds": 0, "cpu_percent": 91.2, "memory_percent": 60.0}],
            "relationship_map": {"nodes": [], "links": []},
            "detection_context": {},
        }

    def tearDown(self):
        self.tmpdir.cleanup()

    def _login(self, client, email, password):
        html = client.get("/auth/login").get_data(as_text=True)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        csrf = m.group(1)
        res = client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": email, "password": password},
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        with client.session_transaction() as sess:
            return sess["csrf_token"]

    def test_all_phase3_pages_and_apis_require_authentication(self):
        anon = self.flask_app.test_client()
        for page in (
            "/cloud",
            "/cloud/devices",
            f"/cloud/devices/{self.alice_active_dev}",
            "/cloud/monitoring",
            "/cloud/incidents",
            "/cloud/settings",
            "/cloud/account",
        ):
            r = anon.get(page)
            self.assertEqual(r.status_code, 302, page)
            self.assertIn("/auth/login", r.headers["Location"])

        for api in (
            "/api/cloud/overview",
            f"/api/cloud/devices/{self.alice_active_dev}",
            "/api/cloud/storage",
            "/api/cloud/telemetry?range=1h",
            "/api/cloud/incidents?page=1",
        ):
            self.assertEqual(anon.get(api).status_code, 401, api)

        self.assertEqual(
            anon.patch(f"/api/cloud/devices/{self.alice_active_dev}/rename", json={"label": "X"}).status_code,
            401,
        )

    def test_phase3_pages_render_and_api_flows_and_no_secret_leaks(self):
        client_a = self.flask_app.test_client()
        csrf_a = self._login(client_a, "alice@phase3.test", "AlicePass123!")

        with client_a.session_transaction() as sess:
            jwt_token = sess["cloud_auth"]["access_token"]

        # All 7 Phase 3 dashboard pages render 200 OK without leaking JWT or secret_hash
        for page in (
            "/cloud",
            "/cloud/devices",
            f"/cloud/devices/{self.alice_active_dev}",
            "/cloud/monitoring",
            "/cloud/incidents",
            "/cloud/settings",
            "/cloud/account",
        ):
            res = client_a.get(page)
            self.assertEqual(res.status_code, 200, page)
            html = res.get_data(as_text=True)
            self.assertNotIn(jwt_token, html)
            self.assertNotIn("SUPER_SECRET_HASH", html)

        # Overview API returns real counts & metrics
        ov = client_a.get("/api/cloud/overview").get_json()
        self.assertEqual(ov["registration_counts"], {"total": 2, "active": 1, "revoked": 1})
        self.assertEqual(ov["connectivity_counts"]["online"], 1)
        self.assertEqual(ov["connectivity_counts"]["revoked"], 1)
        self.assertTrue(ov["fleet_metrics"]["available"])
        self.assertEqual(ov["fleet_metrics"]["freshness"], "FRESH")

        # Device search & filter
        f_search = client_a.get("/api/cloud/devices?q=Prod").get_json()
        self.assertEqual(len(f_search["devices"]), 1)
        f_rev = client_a.get("/api/cloud/devices?registration=REVOKED").get_json()
        self.assertEqual(len(f_rev["devices"]), 1)
        self.assertEqual(f_rev["devices"][0]["id"], self.alice_revoked_dev)

        # Device detail returns safe credentials (key_prefix only, NO secret_hash)
        det = client_a.get(f"/api/cloud/devices/{self.alice_active_dev}").get_json()
        self.assertEqual(det["device"]["connectivity_status"], "ONLINE")
        self.assertEqual(len(det["credentials"]), 1)
        self.assertNotIn("secret_hash", json.dumps(det))

        # Secure device rename: requires CSRF, sends only `label`, blocks REVOKED devices
        self.assertEqual(
            client_a.patch(
                f"/api/cloud/devices/{self.alice_active_dev}/rename",
                json={"label": "NoCsrf"},
            ).status_code,
            400,
        )
        rename_ok = client_a.patch(
            f"/api/cloud/devices/{self.alice_active_dev}/rename",
            json={"label": "Alice-Primary-Renamed", "status": "ACTIVE"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(rename_ok.status_code, 200)
        self.assertEqual(self.backend.last_device_patch_payload, {"label": "Alice-Primary-Renamed"})

        rename_rev = client_a.patch(
            f"/api/cloud/devices/{self.alice_revoked_dev}/rename",
            json={"label": "TryReactivate"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(rename_rev.status_code, 403)

        # Live telemetry pagination & chart_series
        tel = client_a.get(
            f"/api/cloud/telemetry?device_id={self.alice_active_dev}&range=1h&page=1&page_size=2"
        ).get_json()
        self.assertEqual(len(tel["telemetry_batches"]), 2)
        self.assertEqual(tel["pagination"]["total_items"], 3)
        self.assertTrue(tel["pagination"]["has_next"])
        self.assertEqual(tel["freshness"]["status"], "FRESH")
        self.assertEqual(len(tel["chart_series"]), 3)

        # Storage overview & account profile display_name update
        st = client_a.get("/api/cloud/storage").get_json()
        self.assertEqual(st["row_counts"]["devices"], 2)
        self.assertEqual(st["row_counts"]["telemetry_batches"], 3)
        self.assertEqual(st["row_counts"]["incidents"], 1)

        acc_upd = client_a.patch(
            "/api/cloud/account",
            json={"display_name": "Alice SRE"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(acc_upd.status_code, 200)
        self.assertEqual(acc_upd.get_json()["profile"]["display_name"], "Alice SRE")

    def test_cross_account_tenant_isolation_across_phase3_endpoints(self):
        client_b = self.flask_app.test_client()
        csrf_b = self._login(client_b, "bob@phase3.test", "BobPass123!")

        # Bob must see zero of Alice's devices, telemetry, incidents, or storage counts
        ov_b = client_b.get("/api/cloud/overview").get_json()
        self.assertEqual(ov_b["registration_counts"]["total"], 0)
        self.assertFalse(ov_b["fleet_metrics"]["available"])
        self.assertEqual(ov_b["recent_incidents"], [])

        self.assertEqual(
            client_b.get(f"/api/cloud/devices/{self.alice_active_dev}").status_code, 404
        )
        self.assertEqual(
            client_b.patch(
                f"/api/cloud/devices/{self.alice_active_dev}/rename",
                json={"label": "Hijacked"},
                headers={"X-CSRF-Token": csrf_b},
            ).status_code,
            404,
        )
        self.assertEqual(
            client_b.get(
                f"/api/cloud/telemetry?device_id={self.alice_active_dev}&range=1h"
            ).get_json()["telemetry_batches"],
            [],
        )
        self.assertEqual(
            client_b.get(f"/api/cloud/incidents/{self.alice_inc_id}").status_code, 404
        )
        st_b = client_b.get("/api/cloud/storage").get_json()
        self.assertEqual(st_b["row_counts"]["devices"], 0)
        self.assertEqual(st_b["row_counts"]["telemetry_batches"], 0)


if __name__ == "__main__":
    unittest.main()
