"""
Phase 2 Automated Tests (MOCKED Supabase Auth, RLS PostgREST, and Edge Functions).
These tests verify Flask auth flows, session refresh, CSRF protection, protected cloud routes,
cross-user tenant isolation, device pairing/revocation/rotation, and retention cleanup
without contacting any live Supabase server.
"""

import hashlib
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
from cloud.supabase_client import SupabaseClient


class MockSupabaseBackend:
    """In-memory multi-tenant Supabase Auth + RLS-enforcing PostgREST + device-manage simulator."""

    def __init__(self):
        self.users_by_email = {}
        self.tokens = {}  # access_token -> user_id
        self.refresh_tokens = {}  # refresh_token -> user_id
        self.profiles = {}
        self.devices = {}  # device_id -> row
        self.pairing_codes = {}  # code_hash -> row
        self.credentials = {}  # secret_hash -> row
        self.incidents = {}  # incident_id -> row
        self.incident_events = {}  # incident_id -> list
        self.incident_snapshots = {}  # incident_id -> row
        self.telemetry_batches = []
        self.reset_emails_sent = []
        self.verification_emails_sent = []

    def seed_user(self, email, password, confirmed=True, display_name="Operator"):
        uid = str(uuid.uuid4())
        user = {
            "id": uid,
            "email": email.lower(),
            "password": password,
            "email_confirmed_at": "2026-12-10T00:00:00Z" if confirmed else None,
            "user_metadata": {"display_name": display_name},
        }
        self.users_by_email[email.lower()] = user
        self.profiles[uid] = {
            "id": uid,
            "email": email.lower(),
            "display_name": display_name,
            "retention_days": 14,
        }
        return user

    def _issue_tokens(self, uid):
        acc = f"jwt-{uuid.uuid4().hex}"
        ref = f"ref-{uuid.uuid4().hex}"
        self.tokens[acc] = uid
        self.refresh_tokens[ref] = uid
        return acc, ref

    def _auth_uid(self, headers):
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        tok = auth.slice if False else auth[len("Bearer "):].strip()
        return self.tokens.get(tok)

    def _json_resp(self, status, data):
        return status, {"content-type": "application/json"}, json.dumps(data).encode("utf-8")

    def transport(self, method, url, headers, body_bytes, timeout):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        body = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}

        # Require publishable apikey header on every request
        if not headers.get("apikey"):
            return self._json_resp(401, {"error": "Missing apikey"})

        # ---------------- AUTH ENDPOINTS ----------------
        if path == "/auth/v1/signup" and method == "POST":
            email = body.get("email", "").lower()
            password = body.get("password", "")
            if email in self.users_by_email:
                return self._json_resp(422, {"msg": "User already registered"})
            user = self.seed_user(
                email,
                password,
                confirmed=False,
                display_name=(body.get("data") or {}).get("display_name", ""),
            )
            self.verification_emails_sent.append(email)
            return self._json_resp(
                200,
                {
                    "user": {k: v for k, v in user.items() if k != "password"},
                },
            )

        if path == "/auth/v1/token" and method == "POST":
            grant = (qs.get("grant_type") or [""])[0]
            if grant == "password":
                email = body.get("email", "").lower()
                password = body.get("password", "")
                user = self.users_by_email.get(email)
                if not user or user["password"] != password:
                    return self._json_resp(400, {"error_description": "Invalid login credentials"})
                if not user["email_confirmed_at"]:
                    return self._json_resp(
                        400,
                        {"error_code": "email_not_confirmed", "msg": "Email not confirmed"},
                    )
                acc, ref = self._issue_tokens(user["id"])
                return self._json_resp(
                    200,
                    {
                        "access_token": acc,
                        "refresh_token": ref,
                        "expires_in": 3600,
                        "user": {k: v for k, v in user.items() if k != "password"},
                    },
                )
            if grant == "refresh_token":
                ref = body.get("refresh_token", "")
                uid = self.refresh_tokens.get(ref)
                if not uid:
                    return self._json_resp(400, {"error_description": "Invalid refresh token"})
                acc, new_ref = self._issue_tokens(uid)
                return self._json_resp(
                    200,
                    {"access_token": acc, "refresh_token": new_ref, "expires_in": 3600},
                )

        if path == "/auth/v1/user":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"msg": "Invalid JWT"})
            user = next(u for u in self.users_by_email.values() if u["id"] == uid)
            if method == "GET":
                return self._json_resp(200, {k: v for k, v in user.items() if k != "password"})
            if method == "PUT":
                if body.get("password"):
                    user["password"] = body["password"]
                return self._json_resp(200, {k: v for k, v in user.items() if k != "password"})

        if path == "/auth/v1/logout" and method == "POST":
            auth = headers.get("Authorization", "")
            tok = auth[len("Bearer "):].strip() if auth.startswith("Bearer ") else ""
            self.tokens.pop(tok, None)
            return self._json_resp(204, {})

        if path == "/auth/v1/recover" and method == "POST":
            self.reset_emails_sent.append(body.get("email", ""))
            return self._json_resp(200, {})

        if path == "/auth/v1/resend" and method == "POST":
            self.verification_emails_sent.append(body.get("email", ""))
            return self._json_resp(200, {})

        # ---------------- RLS-ENFORCED POSTGREST ----------------
        if path.startswith("/rest/v1/"):
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"message": "Anonymous access forbidden"})

            if path == "/rest/v1/profiles":
                prof = self.profiles.get(uid)
                return self._json_resp(200, [prof] if prof else [])

            if path == "/rest/v1/devices":
                rows = [d for d in self.devices.values() if d["owner_id"] == uid]
                return self._json_resp(200, rows)

            if path == "/rest/v1/incidents":
                inc_eq = (qs.get("id") or [""])[0]
                rows = [i for i in self.incidents.values() if i["owner_id"] == uid]
                if inc_eq.startswith("eq."):
                    target = inc_eq[3:]
                    rows = [i for i in rows if i["id"] == target]
                return self._json_resp(200, rows)

            if path == "/rest/v1/incident_events":
                inc_eq = (qs.get("incident_id") or [""])[0]
                target = inc_eq[3:] if inc_eq.startswith("eq.") else ""
                inc = self.incidents.get(target)
                if not inc or inc["owner_id"] != uid:
                    return self._json_resp(200, [])
                return self._json_resp(200, self.incident_events.get(target, []))

            if path == "/rest/v1/incident_snapshots":
                inc_eq = (qs.get("incident_id") or [""])[0]
                target = inc_eq[3:] if inc_eq.startswith("eq.") else ""
                inc = self.incidents.get(target)
                if not inc or inc["owner_id"] != uid:
                    return self._json_resp(200, [])
                snap = self.incident_snapshots.get(target)
                return self._json_resp(200, [snap] if snap else [])

            if path == "/rest/v1/telemetry_batches":
                rows = [b for b in self.telemetry_batches if b["owner_id"] == uid]
                return self._json_resp(200, rows)

        # ---------------- EDGE FUNCTION: device-manage ----------------
        if path == "/functions/v1/device-manage" and method == "POST":
            uid = self._auth_uid(headers)
            if not uid:
                return self._json_resp(401, {"error": "Invalid user session."})
            action = body.get("action")
            if action == "create_pairing_code":
                raw = f"ABCD-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
                norm = raw.replace("-", "")
                code_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()
                row = {
                    "id": str(uuid.uuid4()),
                    "owner_id": uid,
                    "target_device_id": body.get("target_device_id"),
                    "code_hash": code_hash,
                    "code_prefix": norm[:4],
                    "label": body.get("label", "Workstation"),
                    "expires_at": "2026-12-10T12:00:00Z",
                    "used_at": None,
                }
                self.pairing_codes[code_hash] = row
                return self._json_resp(
                    201,
                    {
                        "pairing_code_id": row["id"],
                        "pairing_code": raw,
                        "code_prefix": row["code_prefix"],
                        "label": row["label"],
                        "expires_at": row["expires_at"],
                    },
                )
            if action == "revoke_device":
                dev = self.devices.get(body.get("device_id", ""))
                if not dev or dev["owner_id"] != uid:
                    return self._json_resp(404, {"error": "Device not found."})
                dev["status"] = "REVOKED"
                for c in self.credentials.values():
                    if c["device_id"] == dev["id"]:
                        c["status"] = "REVOKED"
                return self._json_resp(200, {"device_id": dev["id"], "status": "REVOKED"})
            if action == "rotate_credentials":
                dev = self.devices.get(body.get("device_id", ""))
                if not dev or dev["owner_id"] != uid:
                    return self._json_resp(404, {"error": "Device not found."})
                if dev["status"] == "REVOKED":
                    return self._json_resp(403, {"error": "Cannot rotate credentials for a revoked device."})
                for c in self.credentials.values():
                    if c["device_id"] == dev["id"] and c["status"] == "ACTIVE":
                        c["status"] = "ROTATED"
                raw = f"ROTA-{uuid.uuid4().hex[:4].upper()}-{uuid.uuid4().hex[:4].upper()}"
                return self._json_resp(
                    200,
                    {
                        "device_id": dev["id"],
                        "pairing_code": raw,
                        "expires_at": "2026-12-10T12:00:00Z",
                    },
                )
            if action == "enforce_retention":
                days = int(body.get("retention_days", 14))
                inc_days = int(body.get("incident_retention_days", 90))
                self.profiles[uid]["retention_days"] = days
                self.profiles[uid]["incident_retention_days"] = inc_days
                before = len(self.telemetry_batches)
                self.telemetry_batches = [
                    b for b in self.telemetry_batches
                    if b["owner_id"] != uid or not b.get("_expired")
                ]
                purged = before - len(self.telemetry_batches)
                return self._json_resp(
                    200,
                    {
                        "retention_days": days,
                        "incident_retention_days": inc_days,
                        "purged_telemetry_batches": purged,
                        "purged_incidents": 0,
                    },
                )

        return self._json_resp(404, {"error": f"Unhandled mock route: {method} {path}"})


class TestPhase2AuthAndCloudPortal(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase2_web.db")
        self.backend = MockSupabaseBackend()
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
        self.client = self.flask_app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _extract_csrf(self, html):
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(m, "CSRF token input not found in form HTML")
        return m.group(1)

    def _login(self, test_client, email, password):
        page = test_client.get("/auth/login").get_data(as_text=True)
        csrf = self._extract_csrf(page)
        return test_client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": email, "password": password},
            follow_redirects=False,
        )

    def test_cloud_pages_and_apis_are_protected(self):
        # Unauthenticated browser request redirects to login
        res = self.client.get("/cloud")
        self.assertEqual(res.status_code, 302)
        self.assertIn("/auth/login", res.headers["Location"])

        # Unauthenticated cloud API requests return 401
        for endpoint in (
            "/api/cloud/me",
            "/api/cloud/devices",
            "/api/cloud/incidents",
            "/api/cloud/telemetry",
        ):
            r = self.client.get(endpoint)
            self.assertEqual(r.status_code, 401, endpoint)

        self.assertEqual(self.client.post("/api/cloud/pairing-codes", json={}).status_code, 401)

    def test_registration_verification_resend_login_and_logout(self):
        reg_page = self.client.get("/auth/register").get_data(as_text=True)
        csrf = self._extract_csrf(reg_page)

        # Register new account -> redirects/renders email verification prompt
        res = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "display_name": "Alice Ops",
                "email": "alice@example.com",
                "password": "StrongPassword123!",
                "confirm_password": "StrongPassword123!",
            },
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("EMAIL VERIFICATION REQUIRED", res.get_data(as_text=True))
        self.assertIn("alice@example.com", self.backend.verification_emails_sent)

        # Attempting login before email confirmation is blocked cleanly
        login_fail = self._login(self.client, "alice@example.com", "StrongPassword123!")
        self.assertEqual(login_fail.status_code, 200)
        self.assertIn("not verified", login_fail.get_data(as_text=True).lower())

        # Resend verification link works
        csrf2 = self._extract_csrf(login_fail.get_data(as_text=True))
        resend = self.client.post(
            "/auth/resend-verification",
            data={"csrf_token": csrf2, "email": "alice@example.com"},
        )
        self.assertEqual(resend.status_code, 200)
        self.assertEqual(self.backend.verification_emails_sent.count("alice@example.com"), 2)

        # Confirm email -> login succeeds and accesses /cloud
        self.backend.users_by_email["alice@example.com"]["email_confirmed_at"] = "2026-12-10T01:00:00Z"
        login_ok = self._login(self.client, "alice@example.com", "StrongPassword123!")
        self.assertEqual(login_ok.status_code, 302)
        self.assertIn("/cloud", login_ok.headers["Location"])

        cloud_page = self.client.get("/cloud")
        self.assertEqual(cloud_page.status_code, 200)
        self.assertIn("alice@example.com", cloud_page.get_data(as_text=True))

        # Logout invalidates session
        logout_csrf = self._extract_csrf(cloud_page.get_data(as_text=True))
        out = self.client.post("/auth/logout", data={"csrf_token": logout_csrf})
        self.assertEqual(out.status_code, 302)
        self.assertEqual(self.client.get("/api/cloud/me").status_code, 401)

    def test_password_reset_request_callback_and_update(self):
        user = self.backend.seed_user("bob@example.com", "OldPass1234!", confirmed=True)
        reset_page = self.client.get("/auth/reset-password").get_data(as_text=True)
        csrf = self._extract_csrf(reset_page)

        req_res = self.client.post(
            "/auth/reset-password",
            data={"csrf_token": csrf, "mode": "request", "email": "bob@example.com"},
        )
        self.assertEqual(req_res.status_code, 200)
        self.assertIn("bob@example.com", self.backend.reset_emails_sent)

        # Simulate Supabase recovery callback handoff (verified server-side via get_user)
        acc, ref = self.backend._issue_tokens(user["id"])
        cb_res = self.client.post(
            "/auth/session-from-callback",
            json={
                "access_token": acc,
                "refresh_token": ref,
                "type": "recovery",
                "expires_in": 3600,
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(cb_res.status_code, 200)
        self.assertIn("mode=update", cb_res.get_json()["redirect"])

        # Recovery-only session MUST NOT grant access to /cloud!
        self.assertEqual(self.client.get("/api/cloud/devices").status_code, 401)

        # Complete password update
        upd_res = self.client.post(
            "/auth/reset-password",
            data={
                "csrf_token": csrf,
                "mode": "update",
                "password": "NewSecurePassword99!",
                "confirm_password": "NewSecurePassword99!",
            },
        )
        self.assertEqual(upd_res.status_code, 200)
        self.assertEqual(user["password"], "NewSecurePassword99!")

    def test_session_refresh_and_csrf_protection(self):
        user = self.backend.seed_user("refresh@example.com", "Pass123456!", confirmed=True)
        self._login(self.client, "refresh@example.com", "Pass123456!")

        # Force session expires_at into the near-expiry window to trigger transparent refresh
        with self.client.session_transaction() as sess:
            old_token = sess["cloud_auth"]["access_token"]
            sess["cloud_auth"]["expires_at"] = time.time() + 10
            sess.modified = True

        me = self.client.get("/api/cloud/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.get_json()["user"]["id"], user["id"])
        with self.client.session_transaction() as sess:
            self.assertNotEqual(sess["cloud_auth"]["access_token"], old_token)

        # POST without CSRF token must be rejected 400
        bad_csrf = self.client.post("/api/cloud/pairing-codes", json={"label": "NoCsrf"})
        self.assertEqual(bad_csrf.status_code, 400)

    def test_cross_user_isolation_revocation_rotation_and_retention(self):
        alice = self.backend.seed_user("alice@tenant.io", "AlicePass123!", confirmed=True)
        bob = self.backend.seed_user("bob@tenant.io", "BobPass123!", confirmed=True)

        # Seed Alice's device, incident, and telemetry batches
        alice_dev_id = str(uuid.uuid4())
        self.backend.devices[alice_dev_id] = {
            "id": alice_dev_id,
            "owner_id": alice["id"],
            "agent_device_id": "bb-alice-node-1",
            "label": "Alice Workstation",
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "status": "ACTIVE",
        }
        alice_inc_id = str(uuid.uuid4())
        self.backend.incidents[alice_inc_id] = {
            "id": alice_inc_id,
            "owner_id": alice["id"],
            "device_id": alice_dev_id,
            "local_incident_id": "INC-20261210-100000-AAAA",
            "occurred_at": "2026-12-10T05:00:00Z",
            "title": "SUSPECTED SUSTAINED CPU ANOMALY (92.0%)",
            "severity": "WARN",
            "category": "RESOURCE",
            "summary": "Alice private incident",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "SUSTAINED_CPU_ANOMALY",
        }
        self.backend.telemetry_batches.append(
            {
                "id": str(uuid.uuid4()),
                "owner_id": alice["id"],
                "device_id": alice_dev_id,
                "window_end": "2026-11-01T00:00:00Z",
                "sample_count": 60,
                "cpu_avg": 20.0,
                "cpu_max": 35.0,
                "memory_avg": 50.0,
                "memory_max": 55.0,
                "disk_avg": 40.0,
                "disk_max": 40.0,
                "_expired": True,
            }
        )

        # Client A = Alice, Client B = Bob
        client_a = self.flask_app.test_client()
        client_b = self.flask_app.test_client()
        self._login(client_a, "alice@tenant.io", "AlicePass123!")
        self._login(client_b, "bob@tenant.io", "BobPass123!")

        with client_a.session_transaction() as sa:
            csrf_a = sa["csrf_token"]
        with client_b.session_transaction() as sb:
            csrf_b = sb["csrf_token"]

        # Alice sees her device, incident, and telemetry
        self.assertEqual(len(client_a.get("/api/cloud/devices").get_json()["devices"]), 1)
        self.assertEqual(len(client_a.get("/api/cloud/incidents").get_json()["incidents"]), 1)
        self.assertEqual(
            client_a.get(f"/api/cloud/incidents/{alice_inc_id}").status_code, 200
        )

        # Bob CANNOT see Alice's device, incident, or telemetry, and CANNOT revoke/rotate Alice's device
        self.assertEqual(client_b.get("/api/cloud/devices").get_json()["devices"], [])
        self.assertEqual(client_b.get("/api/cloud/incidents").get_json()["incidents"], [])
        self.assertEqual(client_b.get("/api/cloud/telemetry").get_json()["telemetry_batches"], [])
        self.assertEqual(
            client_b.get(f"/api/cloud/incidents/{alice_inc_id}").status_code, 404
        )
        self.assertEqual(
            client_b.post(
                f"/api/cloud/devices/{alice_dev_id}/revoke",
                json={"reason": "cross-tenant attack"},
                headers={"X-CSRF-Token": csrf_b},
            ).status_code,
            404,
        )
        self.assertEqual(
            client_b.post(
                f"/api/cloud/devices/{alice_dev_id}/rotate",
                json={"mode": "pairing_code"},
                headers={"X-CSRF-Token": csrf_b},
            ).status_code,
            404,
        )

        # Alice creates pairing code, rotates credentials, revokes device, and enforces retention
        pair_res = client_a.post(
            "/api/cloud/pairing-codes",
            json={"label": "Lab-Node", "ttl_minutes": 10},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(pair_res.status_code, 201)
        self.assertIn("pairing_code", pair_res.get_json())

        rot_res = client_a.post(
            f"/api/cloud/devices/{alice_dev_id}/rotate",
            json={"mode": "pairing_code"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(rot_res.status_code, 200)
        self.assertIn("pairing_code", rot_res.get_json())

        rev_res = client_a.post(
            f"/api/cloud/devices/{alice_dev_id}/revoke",
            json={"reason": "Decommissioned"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(rev_res.status_code, 200)
        self.assertEqual(rev_res.get_json()["status"], "REVOKED")

        # Attempting to rotate credentials on an already-REVOKED device must fail with 403
        rot_after_rev = client_a.post(
            f"/api/cloud/devices/{alice_dev_id}/rotate",
            json={"mode": "pairing_code"},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(rot_after_rev.status_code, 403)

        ret_res = client_a.post(
            "/api/cloud/retention",
            json={"retention_days": 7, "incident_retention_days": 60},
            headers={"X-CSRF-Token": csrf_a},
        )
        self.assertEqual(ret_res.status_code, 200)
        self.assertEqual(ret_res.get_json()["purged_telemetry_batches"], 1)
        self.assertEqual(ret_res.get_json()["incident_retention_days"], 60)


if __name__ == "__main__":
    unittest.main()
