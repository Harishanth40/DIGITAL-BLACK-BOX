"""
Phase 5 Automated Tests: Production Readiness, Public Cloud Mode Isolation,
Public SaaS Website, Legal Draft Notices, Customer Onboarding, Windows Agent
Bundle Security, Rate Limiting, HTTPS/CSP/ProxyFix, & Deployment Config Hygiene.
"""

import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import zipfile

from agent.runner import AGENT_VERSION
import app as app_module
import cloud as cloud_pkg
from cloud.config import CloudConfig
from cloud import security as security_module
from cloud.security import SlidingWindowRateLimiter, build_windows_agent_bundle, is_safe_relative_redirect
from cloud.supabase_client import SupabaseClient
from cloud.web import AGENT_BUNDLE_VERSION
import database
import wsgi as wsgi_module

from tests.test_phase2_auth_and_cloud_portal import MockSupabaseBackend

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_STRONG_SECRET = "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if m:
        return m.group(1)
    m2 = re.search(r'data-csrf="([^"]+)"', html_text)
    return m2.group(1) if m2 else ""


class TestPhase5ProductionIsolationAndSecurity(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.backend = MockSupabaseBackend()
        self.user_a = self.backend.seed_user("alice@example.com", "StrongPass!123", confirmed=True, display_name="Alice")
        self.user_b = self.backend.seed_user("bob@example.com", "StrongPass!456", confirmed=True, display_name="Bob")

    def tearDown(self):
        self.tmpdir.cleanup()

    def _make_public_app(
        self,
        *,
        configured: bool = True,
        force_https: bool = False,
        trust_proxy_count: int = 1,
        rate_limit_enabled: bool = True,
        public_signup_enabled=None,
        db_path: str = "",
    ):
        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co" if configured else "",
            supabase_publishable_key="sb_publishable_mock_key" if configured else "",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
            force_https=force_https,
            trust_proxy_count=trust_proxy_count,
            rate_limit_enabled=rate_limit_enabled,
            public_signup_enabled=public_signup_enabled,
        )
        client = SupabaseClient(config=cfg, transport=self.backend.transport)
        return app_module.create_app(
            db_path=db_path or os.path.join(self.tmpdir.name, "must_never_exist.db"),
            cloud_client=client,
            app_mode="cloud_public",
            secret_key=TEST_STRONG_SECRET,
            rate_limiter=SlidingWindowRateLimiter(enabled=rate_limit_enabled),
        )

    def _login(self, client, email: str, password: str, base_url: str = "https://blackbox.example.com"):
        login_page = client.get("/auth/login", base_url=base_url)
        csrf = _extract_csrf(login_page.get_data(as_text=True))
        res = client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": email, "password": password},
            base_url=base_url,
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        return res

    def test_public_cloud_mode_isolates_private_workstation_and_never_touches_sqlite(self):
        # Create a private local SQLite DB with a sensitive local incident
        private_db = os.path.join(self.tmpdir.name, "private_workstation.db")
        database.init_db(db_path=private_db)
        database.save_incident(
            {
                "id": "INC-PRIVATE-LOCAL-999",
                "timestamp": time.time(),
                "formatted_time": "2026-12-10 10:00:00",
                "title": "PRIVATE LOCAL WORKSTATION SECRET INCIDENT",
                "severity": "CRITICAL",
                "category": "RESOURCE",
                "summary": "Private local workstation data that must never appear in cloud_public",
                "metrics_snapshot": {},
                "timeline": [],
                "relationship_map": {},
                "device_id": "bb-local-private",
                "is_simulated": False,
                "verification_status": "CONFIRMED",
                "incident_type": "CPU_ANOMALY",
            },
            db_path=private_db,
        )

        # Also check that a non-existent DB path is NEVER created in cloud_public mode
        never_created_db = os.path.join(self.tmpdir.name, "never_created.db")
        pub_app = self._make_public_app(db_path=never_created_db)
        self.assertTrue(pub_app.config["IS_PUBLIC_CLOUD"])
        self.assertEqual(pub_app.config["APP_MODE"], "cloud_public")
        self.assertIsNone(pub_app.config["BLACKBOX_DB_PATH"])
        self.assertFalse(os.path.exists(never_created_db))

        c = pub_app.test_client()

        # Root serves Public SaaS Landing Page (not local workstation UI)
        home = c.get("/", base_url="https://blackbox.example.com")
        self.assertEqual(home.status_code, 200)
        home_html = home.get_data(as_text=True)
        self.assertIn("5 Minutes Before Failure", home_html)
        self.assertNotIn("LOCAL WORKSTATION", home_html)
        self.assertNotIn("INC-PRIVATE-LOCAL-999", home_html)

        # Every local workstation / SQLite / simulation endpoint MUST return 404 JSON
        blocked_get_routes = [
            "/api/status",
            "/api/device",
            "/api/sync-queue",
            "/api/stream",
            "/api/pulse",
            "/api/incidents",
            "/api/incidents/INC-PRIVATE-LOCAL-999",
            "/api/reconstruct/INC-PRIVATE-LOCAL-999",
            "/api/report/INC-PRIVATE-LOCAL-999",
            "/api/reports",
        ]
        for route in blocked_get_routes:
            res = c.get(route, base_url="https://blackbox.example.com")
            self.assertEqual(res.status_code, 404, f"Local route {route} must be 404 in cloud_public mode")
            body = res.get_json()
            self.assertIsInstance(body, dict)
            self.assertNotIn("INC-PRIVATE-LOCAL-999", str(body))

        sim_res = c.post("/api/simulate", base_url="https://blackbox.example.com")
        self.assertEqual(sim_res.status_code, 404)

        # Auth and cloud pages must not link back to local workstation in cloud_public mode
        login_html = c.get("/auth/login", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertNotIn("LOCAL WORKSTATION", login_html)

        self._login(c, "alice@example.com", "StrongPass!123")
        cloud_html = c.get("/cloud", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertNotIn("LOCAL WORKSTATION", cloud_html)
        self.assertIn("DIGITAL BLACK BOX HOME", cloud_html)

        # Storage endpoint must not expose server-host local_cloud_sync_enabled flag
        storage_res = c.get("/api/cloud/storage", base_url="https://blackbox.example.com")
        self.assertEqual(storage_res.status_code, 200)
        self.assertIsNone(storage_res.get_json()["local_cloud_sync_enabled"])

    def test_public_website_demo_previews_and_draft_legal_pages(self):
        pub_app = self._make_public_app()
        c = pub_app.test_client()

        for path in ("/", "/landing", "/download", "/privacy", "/terms"):
            res = c.get(path, base_url="https://blackbox.example.com")
            self.assertEqual(res.status_code, 200, f"Public page {path} failed")

        landing_html = c.get("/", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("DEMO PREVIEW", landing_html)
        self.assertIn("ILLUSTRATIVE DEMO PREVIEW", landing_html)
        # Default cloud_public Closed Beta mode replaces Create Account with Closed Beta notice
        self.assertIn("CLOSED BETA", landing_html)
        self.assertNotIn("CREATE OPERATOR ACCOUNT", landing_html)
        self.assertIn("/auth/login", landing_html)
        self.assertIn("/download", landing_html)
        # Never fabricate customer testimonials or fake customer counts
        for fabricated in ("10,000+", "trusted by thousands", "99.99% uptime SLA", "Fortune 500"):
            self.assertNotIn(fabricated.lower(), landing_html.lower())

        privacy_html = c.get("/privacy", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("DRAFT DOCUMENT", privacy_html)
        self.assertIn("FOR OPERATOR &amp; LEGAL REVIEW BEFORE PUBLIC PUBLICATION", privacy_html)
        self.assertIn("Row Level Security", privacy_html)
        self.assertIn("14 days", privacy_html)
        self.assertIn("dbb_session", privacy_html)
        self.assertIn("monitoring_consent.json", privacy_html)
        self.assertIn("uninstall_agent.ps1 -PurgeData", privacy_html)
        self.assertIn("Self-service one-click cloud account deletion is not yet available", privacy_html)
        self.assertIn("TO BE COMPLETED BEFORE LAUNCH", privacy_html)
        self.assertIn("Self-Hosted Typography", privacy_html)

        terms_html = c.get("/terms", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("DRAFT TERMS", terms_html)
        self.assertIn("FOR OPERATOR &amp; LEGAL REVIEW BEFORE PUBLIC PUBLICATION", terms_html)
        self.assertIn("CONFIRMED", terms_html)
        self.assertIn("OBSERVED", terms_html)
        self.assertIn("SUSPECTED", terms_html)
        self.assertIn("Customer Responsibilities", terms_html)
        self.assertIn("Permanent Device Revocation", terms_html)
        self.assertIn("TO BE COMPLETED BEFORE LAUNCH", terms_html)

        # Ensure zero fabricated company registration claims appear in legal drafts
        for combined in (privacy_html, terms_html):
            for fabricated_corp in ("Inc.", "LLC", "Pvt. Ltd.", "CIN:", "EIN:", "SOC 2 Type II", "ISO 27001 certified"):
                self.assertNotIn(fabricated_corp, combined)

        # Verify users can directly access both policies during registration when signup is enabled
        open_app = self._make_public_app(public_signup_enabled=True)
        c_open = open_app.test_client()
        open_landing = c_open.get("/", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("/auth/register", open_landing)
        reg_res = c_open.get("/auth/register", base_url="https://blackbox.example.com")
        self.assertEqual(reg_res.status_code, 200)
        reg_html = reg_res.get_data(as_text=True)
        self.assertIn('href="/privacy"', reg_html)
        self.assertIn('href="/terms"', reg_html)
        self.assertIn("Privacy Policy (Draft)", reg_html)
        self.assertIn("Terms of Service (Draft)", reg_html)

    def test_closed_beta_disables_public_signup_while_preserving_existing_login(self):
        pub_app = self._make_public_app()  # cloud_public defaults PUBLIC_SIGNUP_ENABLED=False
        self.assertFalse(pub_app.config["CLOUD_CLIENT"].config.public_signup_enabled)
        c = pub_app.test_client()

        # Readiness probe reflects public_signup_enabled=False
        rz = c.get("/readyz", base_url="https://blackbox.example.com").get_json()
        self.assertFalse(rz["checks"]["public_signup_enabled"])

        # GET /auth/register returns 403 Closed Beta notice with no signup form
        get_reg = c.get("/auth/register", base_url="https://blackbox.example.com")
        self.assertEqual(get_reg.status_code, 403)
        get_reg_html = get_reg.get_data(as_text=True)
        self.assertIn("CLOSED BETA", get_reg_html)
        self.assertNotIn('action="/auth/register"', get_reg_html)
        self.assertIn('href="/privacy"', get_reg_html)
        self.assertIn('href="/terms"', get_reg_html)

        # POST /auth/register (form & JSON) returns 403 and NEVER calls Supabase sign_up
        before_users = set(self.backend.users_by_email.keys())
        post_form = c.post(
            "/auth/register",
            data={
                "email": "intruder@example.com",
                "password": "SomePassword!123",
                "confirm_password": "SomePassword!123",
            },
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(post_form.status_code, 403)
        post_json = c.post(
            "/auth/register",
            json={"email": "intruder2@example.com", "password": "SomePassword!123"},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(post_json.status_code, 403)
        self.assertTrue(post_json.get_json().get("closed_beta"))
        self.assertEqual(set(self.backend.users_by_email.keys()), before_users)

        # Login page hides Create Operator Account and displays Closed Beta notice
        login_html = c.get("/auth/login", base_url="https://blackbox.example.com").get_data(as_text=True)
        self.assertIn("CLOSED BETA", login_html)
        self.assertNotIn("Create Operator Account", login_html)

        # Existing account login & protected Cloud Console access remain fully operational
        self._login(c, "alice@example.com", "StrongPass!123")
        cloud_res = c.get("/cloud", base_url="https://blackbox.example.com")
        self.assertEqual(cloud_res.status_code, 200)
        overview_res = c.get("/api/cloud/overview", base_url="https://blackbox.example.com")
        self.assertEqual(overview_res.status_code, 200)

    def test_self_hosted_fonts_zero_google_cdn_and_strict_csp(self):
        fonts_dir = os.path.join(ROOT, "static", "fonts")
        expected_fonts = [
            "chakra-petch-400.woff2",
            "chakra-petch-500.woff2",
            "chakra-petch-600.woff2",
            "chakra-petch-700.woff2",
            "jetbrains-mono-400.woff2",
            "jetbrains-mono-500.woff2",
            "jetbrains-mono-700.woff2",
            "inter-400.woff2",
            "inter-500.woff2",
            "inter-600.woff2",
        ]
        for fn in expected_fonts:
            fpath = os.path.join(fonts_dir, fn)
            self.assertTrue(os.path.isfile(fpath), f"Missing self-hosted font {fn}")
            with open(fpath, "rb") as fh:
                self.assertEqual(fh.read(4), b"wOF2", f"Invalid WOFF2 file {fn}")
        self.assertTrue(os.path.isfile(os.path.join(fonts_dir, "OFL-NOTICES.txt")))
        self.assertTrue(os.path.isfile(os.path.join(ROOT, "static", "css", "fonts.css")))

        # Zero external Google Fonts links in any HTML template
        templates_dir = os.path.join(ROOT, "templates")
        for fn in os.listdir(templates_dir):
            if fn.endswith(".html"):
                with open(os.path.join(templates_dir, fn), "r", encoding="utf-8") as fh:
                    txt = fh.read()
                self.assertNotIn("fonts.googleapis.com", txt, f"External Google Fonts link found in {fn}")
                self.assertNotIn("fonts.gstatic.com", txt, f"External Google Fonts link found in {fn}")

        # CSP header must not allow external font CDNs, and static font endpoint serves WOFF2
        pub_app = self._make_public_app()
        c = pub_app.test_client()
        res = c.get("/", base_url="https://blackbox.example.com")
        csp = res.headers.get("Content-Security-Policy", "")
        self.assertNotIn("fonts.googleapis.com", csp)
        self.assertNotIn("fonts.gstatic.com", csp)
        self.assertIn("font-src 'self' data:", csp)

        with c.get("/static/fonts/chakra-petch-400.woff2", base_url="https://blackbox.example.com") as font_res:
            self.assertEqual(font_res.status_code, 200)
            self.assertEqual(font_res.data[:4], b"wOF2")

    def test_production_secret_fail_closed_https_hsts_csp_proxy_and_safe_errors(self):
        cfg = CloudConfig(
            supabase_url="https://mockproj.supabase.co",
            supabase_publishable_key="sb_publishable_mock_key",
            app_base_url="https://blackbox.example.com",
            app_mode="cloud_public",
        )
        client = SupabaseClient(config=cfg, transport=self.backend.transport)

        # Fail closed when FLASK_SECRET_KEY is missing, weak, placeholder, or matches a revoked fingerprint
        for bad_secret in (
            "",
            "too-short-secret",
            "REPLACE_WITH_64_HEX_SECRET_KEY_1234567890",
        ):
            with self.assertRaises(RuntimeError):
                app_module.create_app(
                    cloud_client=client,
                    app_mode="cloud_public",
                    secret_key=bad_secret,
                )

        # Verify one-way SHA-256 fingerprint rejection (without embedding any exposed literal)
        self.assertGreaterEqual(len(security_module._FORBIDDEN_SECRET_SHA256_FINGERPRINTS), 1)
        for fp in security_module._FORBIDDEN_SECRET_SHA256_FINGERPRINTS:
            self.assertRegex(fp, r"^[0-9a-f]{64}$")
        synthetic_revoked = "synthetic-revoked-secret-key-for-unit-testing-0123456789abcdef"
        synthetic_fp = hashlib.sha256(synthetic_revoked.lower().encode("utf-8")).hexdigest()
        with mock.patch.object(
            security_module,
            "_FORBIDDEN_SECRET_SHA256_FINGERPRINTS",
            frozenset({synthetic_fp}),
        ):
            with self.assertRaises(RuntimeError):
                app_module.create_app(
                    cloud_client=client,
                    app_mode="cloud_public",
                    secret_key=synthetic_revoked,
                )

        # HTTPS enforcement + ProxyFix + Security headers + HSTS + strict CSP
        https_app = self._make_public_app(force_https=True, trust_proxy_count=1)

        @https_app.route("/_test_boom")
        def _boom():
            raise ValueError("SECRET_INTERNAL_TRACE_12345")

        c = https_app.test_client()

        # Cleartext HTTP GET redirects 301 to HTTPS
        redir = c.get("/", base_url="http://blackbox.example.com")
        self.assertEqual(redir.status_code, 301)
        self.assertTrue(redir.headers["Location"].startswith("https://"))

        # Cleartext HTTP POST is rejected with 403
        post_http = c.post("/auth/login", base_url="http://blackbox.example.com")
        self.assertEqual(post_http.status_code, 403)

        # Health endpoints remain accessible over internal HTTP for Render health probes
        hz_http = c.get("/healthz", base_url="http://127.0.0.1:10000")
        self.assertEqual(hz_http.status_code, 200)

        # Proxied HTTPS (via Render reverse proxy X-Forwarded-Proto: https) succeeds with full headers
        proxied = c.get(
            "/",
            base_url="http://blackbox.example.com",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-For": "203.0.113.42"},
        )
        self.assertEqual(proxied.status_code, 200)
        self.assertEqual(proxied.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(proxied.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(proxied.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertIn("max-age=31536000", proxied.headers.get("Strict-Transport-Security", ""))
        csp = proxied.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertNotIn("script-src 'self' 'unsafe-inline'", csp)
        self.assertIn("camera=()", proxied.headers.get("Permissions-Policy", ""))

        # Session cookie carries Secure, HttpOnly, SameSite=Lax, Path=/, strict non-sliding lifetime
        self.assertTrue(https_app.config["SESSION_COOKIE_SECURE"])
        self.assertTrue(https_app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(https_app.config["SESSION_COOKIE_SAMESITE"], "Lax")
        self.assertEqual(https_app.config["SESSION_COOKIE_PATH"], "/")
        self.assertFalse(https_app.config["SESSION_REFRESH_EACH_REQUEST"])

        # Auth/cloud responses set Vary: Cookie + Cache-Control: no-store
        auth_resp = c.get(
            "/auth/login",
            base_url="http://blackbox.example.com",
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertIn("no-store", auth_resp.headers.get("Cache-Control", ""))
        self.assertIn("Cookie", auth_resp.headers.get("Vary", ""))

        # Safe 500 error handling must never expose internal exception text or tracebacks
        err_resp = c.get(
            "/_test_boom",
            base_url="http://blackbox.example.com",
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(err_resp.status_code, 500)
        err_body = err_resp.get_data(as_text=True)
        self.assertNotIn("SECRET_INTERNAL_TRACE_12345", err_body)
        self.assertNotIn("Traceback", err_body)
        self.assertIn("HTTP 500", err_body)

    def test_healthz_and_readyz_endpoints(self):
        ready_app = self._make_public_app(configured=True)
        c_ready = ready_app.test_client()

        hz = c_ready.get("/healthz")
        self.assertEqual(hz.status_code, 200)
        hz_json = hz.get_json()
        self.assertEqual(hz_json["status"], "ok")
        self.assertEqual(hz_json["mode"], "cloud_public")
        self.assertNotIn(TEST_STRONG_SECRET, str(hz_json))
        self.assertNotIn("sb_publishable", str(hz_json))
        self.assertIn("no-store", hz.headers.get("Cache-Control", ""))

        rz = c_ready.get("/readyz")
        self.assertEqual(rz.status_code, 200)
        rz_json = rz.get_json()
        self.assertEqual(rz_json["status"], "ready")
        self.assertTrue(rz_json["checks"]["supabase_configured"])
        self.assertTrue(rz_json["checks"]["local_workstation_disabled"])

        unconf_app = self._make_public_app(configured=False)
        rz_unconf = unconf_app.test_client().get("/readyz")
        self.assertEqual(rz_unconf.status_code, 503)
        self.assertEqual(rz_unconf.get_json()["status"], "not_ready")

    def test_rate_limiting_open_redirect_and_callback_csrf_rotation(self):
        # Verify open-redirect validation helper directly
        self.assertTrue(is_safe_relative_redirect("/cloud/onboarding"))
        for unsafe in ("//evil.com/phish", r"/\evil.com", "https://evil.com", "/cloud\r\nSet-Cookie: x=1"):
            self.assertFalse(is_safe_relative_redirect(unsafe), f"Must reject unsafe redirect {unsafe!r}")

        pub_app = self._make_public_app(rate_limit_enabled=True)
        c = pub_app.test_client()

        # Open redirect on /auth/login?next=//evil.com must fall back to /cloud
        login_get = c.get("/auth/login?next=//evil.com", base_url="https://blackbox.example.com")
        csrf = _extract_csrf(login_get.get_data(as_text=True))
        login_res = c.post(
            "/auth/login",
            data={
                "csrf_token": csrf,
                "email": "alice@example.com",
                "password": "StrongPass!123",
                "next": "//evil.com",
            },
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(login_res.status_code, 302)
        self.assertTrue(login_res.headers["Location"].endswith("/cloud"))

        # Callback session handoff must rotate CSRF token
        c2 = pub_app.test_client()
        cb_page = c2.get("/auth/callback", base_url="https://blackbox.example.com")
        cb_csrf_before = _extract_csrf(cb_page.get_data(as_text=True))
        self.assertTrue(cb_csrf_before)
        acc, ref = self.backend._issue_tokens(self.user_a["id"])
        cb_post = c2.post(
            "/auth/session-from-callback",
            json={"access_token": acc, "refresh_token": ref, "type": "signup", "expires_in": 3600},
            headers={"X-CSRF-Token": cb_csrf_before},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(cb_post.status_code, 200)
        after_html = c2.get("/cloud", base_url="https://blackbox.example.com").get_data(as_text=True)
        cb_csrf_after = _extract_csrf(after_html)
        self.assertNotEqual(cb_csrf_before, cb_csrf_after)

        # Rate limiting triggers 429 after 15 POST /auth/login hits from same IP
        c3 = pub_app.test_client()
        ip_headers = {"X-Forwarded-For": "198.51.100.77", "X-Forwarded-Proto": "https"}
        csrf3 = _extract_csrf(c3.get("/auth/login", headers=ip_headers).get_data(as_text=True))
        got_429 = False
        for _ in range(18):
            r = c3.post(
                "/auth/login",
                data={"csrf_token": csrf3, "email": "alice@example.com", "password": "wrong-password"},
                headers=ip_headers,
            )
            if r.status_code == 429:
                got_429 = True
                self.assertIn("Retry-After", r.headers)
                break
        self.assertTrue(got_429, "Auth login endpoint must enforce 429 rate limiting")

    def test_customer_onboarding_workflow_and_tenant_isolation(self):
        pub_app = self._make_public_app()
        c_anon = pub_app.test_client()
        self.assertEqual(c_anon.get("/cloud/onboarding", base_url="https://blackbox.example.com").status_code, 302)
        self.assertEqual(c_anon.get("/api/cloud/onboarding/status", base_url="https://blackbox.example.com").status_code, 401)

        c_a = pub_app.test_client()
        c_b = pub_app.test_client()
        self._login(c_a, "alice@example.com", "StrongPass!123")
        self._login(c_b, "bob@example.com", "StrongPass!456")

        # User A opens onboarding page & checks initial status (0 devices)
        onb_page = c_a.get("/cloud/onboarding", base_url="https://blackbox.example.com")
        self.assertEqual(onb_page.status_code, 200)
        csrf_a = _extract_csrf(onb_page.get_data(as_text=True))

        st0 = c_a.get("/api/cloud/onboarding/status", base_url="https://blackbox.example.com").get_json()
        self.assertTrue(st0["account_verified"])
        self.assertEqual(st0["total_devices"], 0)
        self.assertFalse(st0["onboarding_complete"])

        # User A generates a single-use pairing code from onboarding
        pair_code_res = c_a.post(
            "/api/cloud/pairing-codes",
            json={"label": "Alice-Laptop", "ttl_minutes": 10},
            headers={"X-CSRF-Token": csrf_a},
            base_url="https://blackbox.example.com",
        )
        self.assertEqual(pair_code_res.status_code, 201)
        pairing_code = pair_code_res.get_json()["pairing_code"]
        self.assertTrue(len(pairing_code) >= 8)

        # Simulate redeemed pairing creating User A's active device + uploading one telemetry batch
        dev_uuid = "11111111-2222-4333-8444-555555555555"
        self.backend.devices[dev_uuid] = {
            "id": dev_uuid,
            "owner_id": self.user_a["id"],
            "agent_device_id": "bb-alice-laptop-01",
            "label": "Alice-Laptop",
            "hostname_hash": "a" * 64,
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
            "last_seen_at": "2026-12-10T12:01:00Z",
            "revoked_at": None,
            "created_at": "2026-12-10T12:00:00Z",
            "updated_at": "2026-12-10T12:01:00Z",
        }
        self.backend.telemetry_batches.append(
            {
                "id": "batch-onb-1",
                "owner_id": self.user_a["id"],
                "device_id": dev_uuid,
                "window_start": "2026-12-10T12:00:00Z",
                "window_end": "2026-12-10T12:01:00Z",
                "sample_count": 60,
                "cpu_avg": 20.0,
                "cpu_max": 35.0,
                "memory_avg": 55.0,
                "memory_max": 58.0,
                "disk_avg": 45.0,
                "disk_max": 45.0,
                "net_sent_total": 4096,
                "net_recv_total": 8192,
                "created_at": "2026-12-10T12:01:00Z",
            }
        )

        # User A onboarding now reports paired + telemetry complete
        st1 = c_a.get("/api/cloud/onboarding/status", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(st1["active_devices"], 1)
        self.assertTrue(st1["has_telemetry"])
        self.assertTrue(st1["onboarding_complete"])

        # User B remains completely isolated (0 devices)
        st_b = c_b.get("/api/cloud/onboarding/status", base_url="https://blackbox.example.com").get_json()
        self.assertEqual(st_b["total_devices"], 0)
        self.assertEqual(st_b["devices"], [])
        self.assertFalse(st_b["onboarding_complete"])

    def test_windows_agent_bundle_clean_secret_free_and_consent_enforced(self):
        pub_app = self._make_public_app()
        c = pub_app.test_client()

        zip_res = c.get("/download/windows-agent-bundle.zip", base_url="https://blackbox.example.com")
        self.assertEqual(zip_res.status_code, 200)
        zip_bytes = zip_res.data
        actual_sha = hashlib.sha256(zip_bytes).hexdigest()
        self.assertEqual(zip_res.headers.get("X-Content-SHA256"), actual_sha)

        sha_res = c.get("/download/windows-agent-bundle.sha256", base_url="https://blackbox.example.com")
        self.assertEqual(sha_res.status_code, 200)
        self.assertTrue(sha_res.get_data(as_text=True).startswith(actual_sha))

        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            for required in (
                "install_agent.ps1",
                "uninstall_agent.ps1",
                "README_WINDOWS_AGENT.txt",
                "agent_src/agent/runner.py",
                "agent_src/agent/credentials.py",
                "agent_src/agent_launcher.py",
                "agent_src/requirements-agent.txt",
                "packaging/build_agent_exe.ps1",
                "packaging/digital_black_box_agent.spec",
            ):
                self.assertIn(required, names, f"Missing {required} from Windows agent bundle")

            # Strict negative security assertions: NO secrets, DBs, .env, or private reports
            for member in names:
                low = member.lower()
                self.assertFalse(low.endswith(".env") or "/.env" in low, f"Forbidden .env in bundle: {member}")
                self.assertFalse(low.endswith((".db", ".sqlite3", ".pdf")), f"Forbidden binary/db in bundle: {member}")
                self.assertNotIn("device_credentials", low)
                self.assertNotIn("device_identity", low)
                text = zf.read(member).decode("utf-8", errors="ignore")
                self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", text)
                self.assertNotIn("eyJhbGciOi", text)
                self.assertNotRegex(text, r"sb_publishable_[A-Za-z0-9_\-]{12,}")
                self.assertNotRegex(text, r"dbb_live_[A-Za-z0-9_\-]{12,}")

            installer_ps1 = zf.read("install_agent.ps1").decode("utf-8")
            self.assertIn("I AGREE", installer_ps1)
            self.assertIn("-AcceptConsent", installer_ps1)
            self.assertIn("icacls", installer_ps1)
            self.assertIn("Register-ScheduledTask", installer_ps1)
            self.assertIn('[string]$DeviceLabel = "Workstation"', installer_ps1)
            self.assertNotIn("$DeviceLabel = $env:COMPUTERNAME", installer_ps1)

            uninstaller_ps1 = zf.read("uninstall_agent.ps1").decode("utf-8")
            self.assertIn("Unregister-ScheduledTask", uninstaller_ps1)
            self.assertIn("-PurgeData", uninstaller_ps1)

        # Verify agent_launcher consent gate directly
        from installer.windows import agent_launcher

        consent_file = os.path.join(self.tmpdir.name, "consent", "monitoring_consent.json")
        self.assertFalse(agent_launcher.has_recorded_consent(consent_file))
        agent_launcher.record_consent(consent_file)
        self.assertTrue(agent_launcher.has_recorded_consent(consent_file))

        # Verify version bump v2.1.1 and strict exclusion of Flask & server-side cloud modules
        self.assertEqual(AGENT_VERSION, "2.1.1")
        self.assertEqual(AGENT_BUNDLE_VERSION, "2.1.1")
        self.assertIn("digital-black-box-windows-agent-v2.1.1.zip", zip_res.headers.get("Content-Disposition", ""))
        self.assertIn("digital-black-box-windows-agent-v2.1.1.zip", sha_res.get_data(as_text=True))
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            for excluded_server_file in (
                "agent_src/cloud/dashboard.py",
                "agent_src/cloud/reconstruction.py",
                "agent_src/cloud/reports.py",
                "agent_src/cloud/web.py",
                "agent_src/cloud/security.py",
                "agent_src/app.py",
                "agent_src/wsgi.py",
                "agent_src/analyzer.py",
                "agent_src/monitor.py",
            ):
                self.assertNotIn(excluded_server_file, names, f"Server module must not ship in agent ZIP: {excluded_server_file}")
            reqs_txt = zf.read("agent_src/requirements-agent.txt").decode("utf-8").lower()
            self.assertNotIn("flask", reqs_txt)
            self.assertNotIn("gunicorn", reqs_txt)

    def test_cloud_package_lazy_exports_preserve_server_api(self):
        # All existing server-side exports from `cloud` remain importable via PEP 562 lazy loading
        for symbol in (
            "CloudConfig",
            "load_dotenv_file",
            "SupabaseClient",
            "SupabaseError",
            "build_fleet_overview",
            "build_cloud_incident_reconstruction",
            "build_forensic_pdf_report",
            "make_report_filename",
        ):
            self.assertTrue(hasattr(cloud_pkg, symbol), f"Missing lazy export cloud.{symbol}")
            self.assertIsNotNone(getattr(cloud_pkg, symbol))

        # cloud/__init__.py must NOT eagerly import server-only modules at top level
        with open(os.path.join(ROOT, "cloud", "__init__.py"), "r", encoding="utf-8") as fh:
            init_src = fh.read()
        self.assertNotRegex(init_src, r"(?m)^from cloud\.(dashboard|reconstruction|reports|web|security)")

    def test_standalone_zip_runs_cleanly_in_isolated_temp_dir_outside_repo(self):
        zip_bytes, _, _ = build_windows_agent_bundle()
        with tempfile.TemporaryDirectory(prefix="dbb_isolated_zip_") as ext_dir:
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                zf.extractall(ext_dir)

            agent_src = os.path.join(ext_dir, "agent_src")
            data_dir = os.path.join(ext_dir, "isolated_data")
            os.makedirs(data_dir, exist_ok=True)
            db_path = os.path.join(data_dir, "isolated.db")
            id_path = os.path.join(data_dir, "device_identity.json")
            cred_path = os.path.join(data_dir, "device_credentials.json")

            # Clean subprocess environment pointing strictly at extracted agent_src (NOT source repo)
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("BLACKBOX_", "SUPABASE_", "FLASK_", "APP_MODE"))
            }
            clean_env["PYTHONPATH"] = agent_src
            clean_env["BLACKBOX_DB_PATH"] = db_path
            clean_env["BLACKBOX_IDENTITY_FILE"] = id_path
            clean_env["BLACKBOX_DEVICE_CREDENTIAL_FILE"] = cred_path

            # 1. Verify standalone agent runs `--once`, collects real telemetry, creates SQLite DB, and shuts down cleanly
            proc = subprocess.run(
                [sys.executable, "-m", "agent", "--once", "--db-path", db_path, "--identity-file", id_path],
                cwd=agent_src,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Standalone extracted agent failed!\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertNotIn("ModuleNotFoundError", proc.stderr)
            self.assertTrue(os.path.isfile(db_path), "Local SQLite database was not created")
            self.assertTrue(os.path.isfile(id_path), "Device identity file was not created")
            # Pairing and cloud sync must stay disabled unless explicitly requested
            self.assertFalse(os.path.exists(cred_path), "device_credentials.json must not exist without explicit pairing")

            conn = sqlite3.connect(db_path)
            try:
                metric_count = conn.execute("SELECT COUNT(*) FROM metrics_history").fetchone()[0]
                state_row = conn.execute(
                    "SELECT agent_version, status, clean_shutdown FROM agent_state LIMIT 1"
                ).fetchone()
                clean_stop_ev = conn.execute(
                    "SELECT COUNT(*) FROM events_log WHERE message LIKE '%stopped cleanly%'"
                ).fetchone()[0]
            finally:
                conn.close()

            self.assertGreaterEqual(metric_count, 1)
            self.assertIsNotNone(state_row)
            self.assertEqual(state_row[0], "2.1.1")
            self.assertEqual(state_row[1], "STOPPED")
            self.assertEqual(state_row[2], 1)
            self.assertGreaterEqual(clean_stop_ev, 1)

            # 2. Verify packaged agent_launcher.py consent enforcement & status in isolated dir
            declined = subprocess.run(
                [sys.executable, os.path.join(agent_src, "agent_launcher.py"), "run", "--once"],
                cwd=agent_src,
                env=clean_env,
                input="NO\n",
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertNotEqual(declined.returncode, 0)

            accepted = subprocess.run(
                [sys.executable, os.path.join(agent_src, "agent_launcher.py"), "--accept-consent", "status"],
                cwd=agent_src,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            status_data = json.loads(accepted.stdout)
            self.assertFalse(status_data["paired"])
            self.assertFalse(status_data["cloud_sync_enabled"])

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell installer isolation test runs on Windows")
    def test_windows_installer_custom_dir_isolation_run_and_clean_uninstall(self):
        zip_bytes, _, _ = build_windows_agent_bundle()
        with tempfile.TemporaryDirectory(prefix="dbb_ps_inst_") as tmp_root:
            extract_dir = os.path.join(tmp_root, "extracted")
            custom_install = os.path.join(tmp_root, "CustomInstall", "Agent")
            custom_data = os.path.join(tmp_root, "CustomInstall", "Data")
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                zf.extractall(extract_dir)

            install_ps1 = os.path.join(extract_dir, "install_agent.ps1")
            clean_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("BLACKBOX_", "SUPABASE_", "FLASK_", "APP_MODE"))
            }

            # 1. Install into custom directory with explicit consent, NO startup, NO pairing
            inst_proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    install_ps1,
                    "-InstallDir",
                    custom_install,
                    "-DataDir",
                    custom_data,
                    "-PythonExe",
                    sys.executable,
                    "-SkipVenv",
                    "-AcceptConsent",
                ],
                cwd=extract_dir,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(
                inst_proc.returncode,
                0,
                f"install_agent.ps1 failed!\nSTDOUT:\n{inst_proc.stdout}\nSTDERR:\n{inst_proc.stderr}",
            )

            # Verify install_manifest.json enforces isolated naming and disabled defaults
            manifest_path = os.path.join(custom_install, "install_manifest.json")
            self.assertTrue(os.path.isfile(manifest_path))
            with open(manifest_path, "r", encoding="utf-8-sig") as fh:
                manifest = json.load(fh)
            self.assertEqual(manifest["agent_version"], "2.1.1")
            self.assertFalse(manifest["is_default_dir"])
            self.assertRegex(manifest["task_name"], r"^DigitalBlackBoxAgent-[0-9a-f]{8}$")
            self.assertRegex(manifest["startup_file"], r"^DigitalBlackBoxAgent-[0-9a-f]{8}\.cmd$")
            self.assertNotEqual(manifest["task_name"], "DigitalBlackBoxAgent")
            self.assertNotEqual(manifest["startup_file"], "DigitalBlackBoxAgent.cmd")
            self.assertFalse(manifest["startup_registered"])
            self.assertEqual(manifest["startup_mechanism"], "none")
            self.assertFalse(manifest["cloud_paired"])
            self.assertFalse(os.path.exists(os.path.join(custom_data, "device_credentials.json")))

            # 2. Execute generated run_agent.ps1 --once from custom install dir
            run_ps1 = os.path.join(custom_install, "run_agent.ps1")
            run_proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    run_ps1,
                    "--once",
                ],
                cwd=tmp_root,
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            self.assertEqual(
                run_proc.returncode,
                0,
                f"run_agent.ps1 --once failed!\nSTDOUT:\n{run_proc.stdout}\nSTDERR:\n{run_proc.stderr}",
            )
            self.assertNotIn("ModuleNotFoundError", run_proc.stderr)

            custom_db = os.path.join(custom_data, "blackbox.db")
            self.assertTrue(os.path.isfile(custom_db))
            conn = sqlite3.connect(custom_db)
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM metrics_history").fetchone()[0]
                st = conn.execute("SELECT agent_version, status, clean_shutdown FROM agent_state LIMIT 1").fetchone()
            finally:
                conn.close()
            self.assertGreaterEqual(cnt, 1)
            self.assertEqual(st, ("2.1.1", "STOPPED", 1))
            self.assertFalse(os.path.exists(os.path.join(custom_data, "device_credentials.json")))

            # 3. Clean uninstall with -PurgeData removes ONLY this custom installation
            uninstall_ps1 = os.path.join(custom_install, "uninstall_agent.ps1")
            uninst_proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    uninstall_ps1,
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
            self.assertEqual(
                uninst_proc.returncode,
                0,
                f"uninstall_agent.ps1 failed!\nSTDOUT:\n{uninst_proc.stdout}\nSTDERR:\n{uninst_proc.stderr}",
            )
            self.assertFalse(os.path.exists(custom_install))
            self.assertFalse(os.path.exists(custom_data))

    def test_deployment_configs_wsgi_and_env_example_security_hygiene(self):
        def _read(*parts):
            with open(os.path.join(ROOT, *parts), "r", encoding="utf-8") as fh:
                return fh.read()

        # render.yaml checks
        render_yaml = _read("render.yaml")
        self.assertIn("plan: free", render_yaml)
        self.assertIn("gunicorn wsgi:application", render_yaml)
        self.assertIn("healthCheckPath: /healthz", render_yaml)
        self.assertIn('value: "cloud_public"', render_yaml)
        self.assertIn("PUBLIC_SIGNUP_ENABLED", render_yaml)
        self.assertIn('value: "false"', render_yaml)
        self.assertIn("generateValue: true", render_yaml)
        self.assertIn("sync: false", render_yaml)
        self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", render_yaml)
        self.assertNotRegex(render_yaml, r"sb_publishable_[A-Za-z0-9_\-]{12,}")

        # Dockerfile & .dockerignore & Procfile & requirements.txt
        dockerfile = _read("Dockerfile")
        self.assertIn("APP_MODE=cloud_public", dockerfile)
        self.assertIn("PUBLIC_SIGNUP_ENABLED=false", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertIn("gunicorn wsgi:application", dockerfile)
        self.assertIn("/healthz", dockerfile)

        dockerignore = _read(".dockerignore")
        for pat in (".env", "*.db", "data/", "*device_credentials*.json", "*.pdf"):
            self.assertIn(pat, dockerignore)

        procfile = _read("Procfile")
        self.assertIn("gunicorn wsgi:application", procfile)

        reqs = _read("requirements.txt")
        self.assertIn("gunicorn", reqs)
        self.assertIn("waitress", reqs)

        # .env.example MUST contain placeholders only (never real keys/project refs)
        env_example = _read(".env.example")
        self.assertIn("APP_MODE=local", env_example)
        self.assertIn("PUBLIC_SIGNUP_ENABLED=false", env_example)
        self.assertIn("SUPABASE_URL=https://YOUR_PROJECT_REF.supabase.co", env_example)
        self.assertIn("SUPABASE_PUBLISHABLE_KEY=YOUR_SUPABASE_PUBLISHABLE_KEY", env_example)
        self.assertIn("FLASK_SECRET_KEY=REPLACE_WITH_64_HEX_SECRET_KEY", env_example)
        self.assertNotIn("supabase.com/dashboard/project/", env_example)
        self.assertNotRegex(env_example, r"sb_publishable_[A-Za-z0-9_\-]{12,}")
        self.assertNotRegex(env_example, r"FLASK_SECRET_KEY=[0-9a-f]{32,}")

        # .gitignore excludes exported reports, backups, & local artifacts
        gitignore = _read(".gitignore")
        for pat in (
            ".env",
            "*.db",
            "data/",
            "device_credentials.json",
            "*.pdf",
            "CLD-RPT-*.json",
            "dbb-forensic-report-*.json",
            "monitoring_consent.json",
            "*.dump",
        ):
            self.assertIn(pat, gitignore)

        # Verify git check-ignore actively blocks every sensitive artifact pattern
        for sensitive_path in (
            ".env",
            ".env.production",
            "blackbox.db",
            "blackbox.db-wal",
            "data/device_credentials.json",
            "data/device_identity.json",
            "monitoring_consent.json",
            "dbb-forensic-report-INC-20261210-165613-2F43.json",
            "dbb-forensic-report-INC-20261210-165613-2F43.pdf",
            "CLD-RPT-test.json",
            "dbb-backup-20261210.dump",
        ):
            rc = subprocess.run(
                ["git", "check-ignore", "-q", "--no-index", sensitive_path],
                cwd=ROOT,
                check=False,
            ).returncode
            self.assertEqual(rc, 0, f"Sensitive file path is NOT ignored by Git: {sensitive_path}")

        # Dockerfile must use explicit allowlisted COPY (never `COPY . /app`)
        self.assertNotRegex(dockerfile, r"(?m)^\s*COPY\s+\.\s+")
        for pat in ("dbb-forensic-report-*.json", "*.dump"):
            self.assertIn(pat, dockerignore)

        # Legacy GitHub Pages workflow publishing the whole repository must stay disabled/removed
        legacy_workflow = os.path.join(ROOT, ".github", "workflows", "deploy.yml")
        self.assertFalse(
            os.path.exists(legacy_workflow),
            "Legacy GitHub Pages deploy.yml must remain disabled/removed.",
        )
        workflows_dir = os.path.join(ROOT, ".github", "workflows")
        if os.path.isdir(workflows_dir):
            for wf in os.listdir(workflows_dir):
                wf_txt = _read(".github", "workflows", wf)
                self.assertNotIn("publish_dir: ./", wf_txt)
                self.assertNotIn("peaceiris/actions-gh-pages", wf_txt)

        # cloud/security.py must never store a raw 64-hex secret literal inside _FORBIDDEN_SECRET_PATTERNS
        sec_src = _read("cloud", "security.py")
        patterns_block = sec_src.split("_FORBIDDEN_SECRET_PATTERNS")[1].split(")")[0]
        self.assertNotRegex(patterns_block, r"[0-9a-f]{32,}")

        # Verify exact cloud_public URL map contains ZERO private local workstation routes
        pub_app = self._make_public_app()
        registered_rules = {r.rule for r in pub_app.url_map.iter_rules()}
        for forbidden_rule in (
            "/api/status",
            "/api/device",
            "/api/sync-queue",
            "/api/stream",
            "/api/pulse",
            "/api/incidents",
            "/api/incidents/<path:incident_id>",
            "/api/reconstruct/<path:incident_id>",
            "/api/simulate",
            "/api/report/<path:incident_id>",
            "/api/reports",
        ):
            self.assertNotIn(
                forbidden_rule,
                registered_rules,
                f"Private local route {forbidden_rule} leaked into cloud_public url_map!",
            )

        # wsgi.create_production_app() defaults cleanly to cloud_public when secret is supplied
        old_env = {k: os.environ.get(k) for k in ("APP_MODE", "FLASK_SECRET_KEY", "FORCE_HTTPS")}
        try:
            os.environ["APP_MODE"] = "cloud_public"
            os.environ["FLASK_SECRET_KEY"] = TEST_STRONG_SECRET
            os.environ["FORCE_HTTPS"] = "0"
            prod_app = wsgi_module.create_production_app()
            self.assertTrue(prod_app.config["IS_PUBLIC_CLOUD"])
            self.assertIsNone(prod_app.config["BLACKBOX_DB_PATH"])
        finally:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
