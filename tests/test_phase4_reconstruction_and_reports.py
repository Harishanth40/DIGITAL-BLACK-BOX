"""
Phase 4 Automated Tests (Offline/Local + Mocked RLS Supabase + Real Flask App).

Verifies:
- Zero ResourceWarnings on urllib HTTPError cleanup (real local loopback HTTP server).
- Five-minute Cloud Time Machine reconstruction & honest missing-window detection (no fabrication).
- Deterministic incident analysis (confirmed vs observed vs suspected vs limitations).
- Simulated-incident rejection at cloud investigation and report boundaries.
- Downloadable JSON & pure-Python vector PDF 1.4 forensic report integrity & secret scrubbing.
- Incident search, classification, severity, device, and date-range filters.
- Cross-account isolation across investigation pages, APIs, JSON reports, and PDF reports.
- Session CSRF rotation and HTTP security headers.
"""

import gc
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse
import uuid
import warnings
import zlib

import app as app_module
from cloud.config import CloudConfig
from cloud.dashboard import epoch_to_iso_utc
from cloud.reconstruction import (
    FORENSIC_DISCLAIMER,
    build_cloud_incident_reconstruction,
    is_simulated_incident_record,
)
from cloud.reports import build_forensic_json_report, build_forensic_pdf_report
from cloud.supabase_client import SupabaseClient, default_http_transport


class _ErrorStatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        code = 401 if "401" in self.path else (404 if "404" in self.path else 500)
        body = json.dumps({"error": f"status-{code}"}).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return  # Keep test output clean


class MockPhase4SupabaseBackend:
    """Multi-tenant RLS-enforcing mock Supabase backend supporting Phase 4 incident queries."""

    def __init__(self):
        self.users_by_email = {}
        self.tokens = {}
        self.profiles = {}
        self.devices = {}
        self.incidents = {}
        self.incident_events = {}
        self.incident_snapshots = {}
        self.last_incidents_query = ""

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

        if path.startswith("/rest/v1/"):
            uid = self._auth_uid(headers)
            if not uid:
                return self._resp(401, {"message": "JWT required"})

            limit = int((qs.get("limit") or ["100"])[0])
            offset = int((qs.get("offset") or ["0"])[0])

            if path == "/rest/v1/devices":
                rows = [d for d in self.devices.values() if d["owner_id"] == uid]
                id_eq = (qs.get("id") or [""])[0]
                if id_eq.startswith("eq."):
                    rows = [d for d in rows if d["id"] == id_eq[3:]]
                return self._resp(200, rows[offset : offset + limit])

            if path == "/rest/v1/incidents":
                self.last_incidents_query = parsed.query
                rows = [i for i in self.incidents.values() if i["owner_id"] == uid]
                for field in ("id", "device_id", "severity", "verification_status", "classification"):
                    flt = (qs.get(field) or [""])[0]
                    if flt.startswith("eq."):
                        val = flt[3:]
                        if field == "id":
                            try:
                                uuid.UUID(val)
                            except ValueError:
                                return self._resp(
                                    400,
                                    {"code": "22P02", "message": "invalid input syntax for type uuid"},
                                )
                        rows = [i for i in rows if i.get(field) == val]

                for occ_flt in qs.get("occurred_at") or []:
                    if occ_flt.startswith("gte."):
                        rows = [i for i in rows if i["occurred_at"] >= occ_flt[4:]]
                    elif occ_flt.startswith("lte."):
                        rows = [i for i in rows if i["occurred_at"] <= occ_flt[4:]]

                or_clause = (qs.get("or") or [""])[0]
                if or_clause:
                    m = re.search(r"ilike\.\*([^*]+)\*", or_clause)
                    if m:
                        needle = m.group(1).lower()
                        rows = [
                            i
                            for i in rows
                            if needle in " ".join(
                                str(i.get(k) or "")
                                for k in ("title", "summary", "local_incident_id", "category", "incident_type")
                            ).lower()
                        ]

                if method == "DELETE":
                    deleted = []
                    for r in rows:
                        self.incidents.pop(r["id"], None)
                        self.incident_events.pop(r["id"], None)
                        self.incident_snapshots.pop(r["id"], None)
                        deleted.append({"id": r["id"]})
                    return self._resp(200, deleted)

                rows.sort(key=lambda i: i["occurred_at"], reverse=True)
                total = len(rows)
                sliced = rows[offset : offset + limit]
                return self._resp(
                    200,
                    sliced,
                    {"content-range": f"{offset}-{offset + max(0, len(sliced) - 1)}/{total}"},
                )

            if path == "/rest/v1/incident_events":
                inc_eq = (qs.get("incident_id") or [""])[0]
                target = inc_eq[3:] if inc_eq.startswith("eq.") else ""
                inc = self.incidents.get(target)
                if not inc or inc["owner_id"] != uid:
                    return self._resp(200, [])
                return self._resp(200, self.incident_events.get(target, []))

            if path == "/rest/v1/incident_snapshots":
                inc_eq = (qs.get("incident_id") or [""])[0]
                target = inc_eq[3:] if inc_eq.startswith("eq.") else ""
                inc = self.incidents.get(target)
                if not inc or inc["owner_id"] != uid:
                    return self._resp(200, [])
                snap = self.incident_snapshots.get(target)
                return self._resp(200, [snap] if snap else [])

        return self._resp(404, {"error": f"Unhandled route {method} {path}"})


def _extract_pdf_page_streams(pdf_bytes: bytes):
    """Decompresses each FlateDecode page stream inside a generated PDF separately."""
    chunks = []
    pos = 0
    while True:
        start = pdf_bytes.find(b"stream\n", pos)
        if start == -1:
            break
        start += len(b"stream\n")
        end = pdf_bytes.find(b"\nendstream", start)
        if end == -1:
            break
        raw = pdf_bytes[start:end]
        try:
            chunks.append(zlib.decompress(raw).decode("ascii", errors="replace"))
        except zlib.error:
            chunks.append(raw.decode("ascii", errors="replace"))
        pos = end + len(b"\nendstream")
    return chunks


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    return "\n".join(_extract_pdf_page_streams(pdf_bytes))


class TestPhase4HttpCleanupAndReconstruction(unittest.TestCase):
    def test_http_error_cleanup_emits_zero_resource_warnings(self):
        server = HTTPServer(("127.0.0.1", 0), _ErrorStatusHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Ensure loopback test server traffic bypasses any ambient HTTP_PROXY env vars
            with mock.patch.dict(
                os.environ,
                {"NO_PROXY": "127.0.0.1,localhost", "HTTP_PROXY": "", "HTTPS_PROXY": ""},
            ):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always", ResourceWarning)
                    for code in (401, 404, 500):
                        status, hdrs, body = default_http_transport(
                            "GET",
                            f"http://127.0.0.1:{port}/status/{code}",
                            {"Accept": "application/json"},
                            None,
                            5.0,
                        )
                        self.assertEqual(status, code)
                        self.assertEqual(hdrs.get("content-type"), "application/json")
                        self.assertEqual(
                            json.loads(body.decode("utf-8"))["error"], f"status-{code}"
                        )
                    gc.collect()

            res_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(
                res_warnings,
                [],
                f"Expected zero ResourceWarnings from HTTPError cleanup, got: {res_warnings}",
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_reconstruction_missing_windows_and_zero_fabrication(self):
        anchor = 1796900000.0
        base_inc = {
            "id": str(uuid.uuid4()),
            "device_id": str(uuid.uuid4()),
            "local_incident_id": "INC-20261210-160000-ABCD",
            "occurred_at": epoch_to_iso_utc(anchor),
            "title": "SUSPECTED SUSTAINED CPU ANOMALY (96.0%)",
            "severity": "CRITICAL",
            "category": "RESOURCE",
            "summary": "CPU remained above 95% prior to trigger.",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "SUSTAINED_CPU_ANOMALY",
        }

        # 1. Partial window with leading gap (-300..-180), internal gap (-150..-90), and trailing gap (-30..0)
        partial_series = []
        net_tx = 10000
        net_rx = 20000
        for off in list(range(-180, -149, 2)) + list(range(-90, -29, 2)):
            net_tx += 2048
            net_rx += 4096
            partial_series.append(
                {
                    "offset_seconds": off,
                    "timestamp": anchor + off,
                    "cpu_percent": 96.0 if off >= -60 else 42.0,
                    "memory_percent": 87.5 if off >= -60 else 65.0,
                    "disk_percent": 52.0,
                    "net_sent": net_tx,
                    "net_recv": net_rx,
                    "processes": [{"pid": 4242, "name": "worker.exe", "cpu": 74.5, "mem": 21.0, "status": "running"}],
                }
            )

        recon = build_cloud_incident_reconstruction(
            incident=base_inc,
            events=[
                {"event_order": 0, "offset_seconds": -60, "event_time": "15:59:00", "category": "RESOURCE", "severity": "WARN", "message": "CPU crossed 80%"},
                {"event_order": 1, "offset_seconds": 0, "event_time": "16:00:00", "category": "RESOURCE", "severity": "CRITICAL", "message": "Sustained CPU saturation"},
            ],
            snapshot={"window_seconds": 300, "sample_count": len(partial_series), "telemetry_series": partial_series},
            device={"id": base_inc["device_id"], "label": "Audit-Box", "os_family": "Windows", "os_release": "11", "architecture": "AMD64", "cpu_count": 8, "status": "ACTIVE"},
        )
        self.assertIsNotNone(recon)
        # Never fabricates samples
        self.assertEqual(len(recon["telemetry_series"]), len(partial_series))
        cov = recon["coverage"]
        self.assertFalse(cov["is_complete"])
        kinds = [g["kind"] for g in cov["missing_intervals"]]
        self.assertIn("LEADING_UNRECORDED", kinds)
        self.assertIn("INTERNAL_GAP", kinds)
        self.assertIn("TRAILING_UNRECORDED", kinds)

        # Sample right after the 60s internal gap (-90) must NOT compute bogus network rate across the gap
        sample_after_gap = next(s for s in recon["telemetry_series"] if s["offset_seconds"] == -90)
        self.assertIsNone(sample_after_gap["net_sent_kbps"])
        self.assertIsNone(sample_after_gap["net_recv_kbps"])

        # Deterministic analysis must separate confirmed/observed vs suspected and include disclaimer
        analysis = recon["analysis"]
        self.assertEqual(analysis["disclaimer"], FORENSIC_DISCLAIMER)
        self.assertTrue(len(analysis["confirmed_observations"]) >= 2)
        self.assertTrue(any(f["confidence"] == "SUSPECTED" for f in analysis["suspected_contributing_factors"]))
        self.assertTrue(any("Incomplete recording window" in lim for lim in analysis["analysis_limitations"]))
        self.assertTrue(len(recon["relationship_map"]["nodes"]) >= 2)

        # 2. Empty snapshot -> UNAVAILABLE with zero fabricated metrics
        empty_recon = build_cloud_incident_reconstruction(
            incident=base_inc,
            events=[],
            snapshot={"window_seconds": 300, "sample_count": 0, "telemetry_series": []},
        )
        self.assertEqual(empty_recon["coverage"]["recording_status"], "UNAVAILABLE")
        self.assertEqual(empty_recon["coverage"]["coverage_percent"], 0.0)
        self.assertFalse(empty_recon["analysis"]["resource_summary"]["cpu"]["available"])
        self.assertIsNone(empty_recon["analysis"]["resource_summary"]["cpu"]["avg"])

        # 3. Complete 5-minute recording window -> COMPLETE
        full_series = [
            {
                "offset_seconds": off,
                "timestamp": anchor + off,
                "cpu_percent": 25.0,
                "memory_percent": 48.0,
                "disk_percent": 40.0,
                "net_sent": 1000 + (off + 300) * 100,
                "net_recv": 2000 + (off + 300) * 200,
                "processes": [],
            }
            for off in range(-300, 1, 2)
        ]
        full_recon = build_cloud_incident_reconstruction(
            incident=base_inc,
            events=[],
            snapshot={"window_seconds": 300, "sample_count": len(full_series), "telemetry_series": full_series},
        )
        self.assertTrue(full_recon["coverage"]["is_complete"])
        self.assertEqual(full_recon["coverage"]["recording_status"], "COMPLETE")
        self.assertEqual(full_recon["coverage"]["missing_intervals"], [])

    def test_classifications_preserved_and_simulated_blocked(self):
        anchor = 1796900000.0
        for ver, cls_name in (
            ("CONFIRMED", "CONFIRMED_UNEXPECTED_FAILURE"),
            ("OBSERVED", "OBSERVED_PROCESS_TERMINATION"),
            ("SUSPECTED", "RESOURCE_ANOMALY"),
        ):
            rec = build_cloud_incident_reconstruction(
                incident={
                    "id": str(uuid.uuid4()),
                    "device_id": str(uuid.uuid4()),
                    "local_incident_id": f"INC-REAL-{ver}",
                    "occurred_at": epoch_to_iso_utc(anchor),
                    "title": f"{ver} test event",
                    "severity": "CRITICAL" if ver == "CONFIRMED" else "WARN",
                    "category": "SYS.FAILURE",
                    "summary": "Real recorded host incident.",
                    "verification_status": ver,
                    "classification": cls_name,
                    "incident_type": "UNEXPECTED_RESTART" if ver == "CONFIRMED" else "PROCESS_TERMINATED",
                },
                snapshot={"window_seconds": 300, "telemetry_series": [], "detection_context": {"observed_gap_seconds": 45}},
            )
            self.assertIsNotNone(rec)
            self.assertEqual(rec["incident"]["verification_status"], ver)
            self.assertEqual(rec["incident"]["classification"], cls_name)
            self.assertEqual(rec["analysis"]["confirmed_observations"][0]["tier"], ver)

        # Simulated records must be rejected at reconstruction boundary
        for bad in (
            {"local_incident_id": "SIM-2026-001", "title": "Crash test", "verification_status": "SUSPECTED"},
            {"local_incident_id": "INC-100", "title": "SIMULATED RAM SPIKE", "verification_status": "SUSPECTED"},
            {"local_incident_id": "INC-101", "title": "Demo", "is_simulated": True, "verification_status": "SUSPECTED"},
            {"local_incident_id": "INC-102", "title": "Demo", "verification_status": "SIMULATED"},
        ):
            self.assertTrue(is_simulated_incident_record(bad))
            self.assertIsNone(build_cloud_incident_reconstruction(bad))

    def test_pdf_and_json_reports_valid_and_scrub_secrets(self):
        anchor = 1796900000.0
        recon = build_cloud_incident_reconstruction(
            incident={
                "id": str(uuid.uuid4()),
                "device_id": str(uuid.uuid4()),
                "local_incident_id": "INC-20261210-161500-BEEF",
                "occurred_at": epoch_to_iso_utc(anchor),
                "title": "CONFIRMED UNEXPECTED SYSTEM RESTART (<script>alert(1)</script>) ) Tj (BAD",
                "severity": "CRITICAL",
                "category": "SYS.FAILURE",
                "summary": "Boot timestamp changed without clean shutdown.",
                "verification_status": "CONFIRMED",
                "classification": "CONFIRMED_UNEXPECTED_FAILURE",
                "incident_type": "UNEXPECTED_RESTART",
            },
            events=[
                {"event_order": 0, "offset_seconds": -40, "event_time": "16:14:20", "category": "RESOURCE", "severity": "WARN", "message": "RAM reached 91.2%"},
                {"event_order": 1, "offset_seconds": 0, "event_time": "16:15:00", "category": "SYS.FAILURE", "severity": "CRITICAL", "message": "Unexpected reboot confirmed"},
            ],
            snapshot={
                "window_seconds": 300,
                "sample_count": 3,
                "telemetry_series": [
                    {
                        "offset_seconds": -42,
                        "timestamp": anchor - 42,
                        "cpu_percent": 75.0,
                        "memory_percent": 88.0,
                        "disk_percent": 61.0,
                        "net_sent": 1000,
                        "net_recv": 2000,
                        "processes": [{"pid": 111, "name": "db_worker.exe", "cpu": 62.0, "mem": 44.0, "cmdline": "SECRET_CMDLINE_LEAK"}],
                    },
                    {
                        "offset_seconds": -40,
                        "timestamp": anchor - 40,
                        "cpu_percent": 82.0,
                        "memory_percent": 91.2,
                        "disk_percent": 61.0,
                        "net_sent": 5096,
                        "net_recv": 10192,
                        "processes": [{"pid": 111, "name": "db_worker.exe", "cpu": 68.0, "mem": 46.0}],
                    },
                ],
                "detection_context": {
                    "observed_gap_seconds": 40,
                    "secret_hash": "MUST_NOT_APPEAR_IN_REPORT",
                    "access_token": "JWT_MUST_NOT_APPEAR",
                    "password": "SUPER_SECRET_PASSWORD",
                },
            },
            device={
                "id": "dev-1",
                "label": "Prod-Forensic-Node",
                "agent_device_id": "bb-node-01",
                "hostname_hash": "aabbccddeeff0011",
                "os_family": "Windows",
                "os_release": "11",
                "architecture": "AMD64",
                "cpu_count": 16,
                "status": "ACTIVE",
                "device_secret": "dbb_live_NEVER_EXPORT",
            },
        )

        json_report = build_forensic_json_report(recon)
        json_dump = json.dumps(json_report)
        self.assertEqual(json_report["schema_version"], "4.2")
        self.assertFalse(json_report["is_simulated"])
        for forbidden in ("MUST_NOT_APPEAR_IN_REPORT", "JWT_MUST_NOT_APPEAR", "SUPER_SECRET_PASSWORD", "dbb_live_NEVER_EXPORT", "SECRET_CMDLINE_LEAK"):
            self.assertNotIn(forbidden, json_dump)

        pdf_bytes = build_forensic_pdf_report(recon)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4\n"))
        self.assertTrue(pdf_bytes.endswith(b"%%EOF\n"))
        self.assertIn(b"xref\n", pdf_bytes)
        self.assertIn(b"startxref\n", pdf_bytes)

        decompressed = _extract_pdf_text_streams(pdf_bytes)
        self.assertIn("DIGITAL BLACK BOX // CLOUD FORENSIC INVESTIGATION REPORT", decompressed)
        self.assertIn("Prod-Forensic-Node", decompressed)
        self.assertIn("CONFIRMED_UNEXPECTED_FAILURE", decompressed)
        self.assertIn("HISTORICAL CPU / MEMORY / DISK UTILIZATION", decompressed)
        self.assertIn("INCOMPLETE RECORDING NOTICE", decompressed)
        self.assertIn("EVIDENCE BOUNDARIES & LIMITATIONS", decompressed)
        # Escaped parenthesis prevents PDF operator injection
        self.assertIn(r"\) Tj \(BAD", decompressed)
        for forbidden in ("MUST_NOT_APPEAR_IN_REPORT", "JWT_MUST_NOT_APPEAR", "SUPER_SECRET_PASSWORD", "dbb_live_NEVER_EXPORT"):
            self.assertNotIn(forbidden, decompressed)


class TestPhase4WebInvestigationAndIsolation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase4_web.db")
        self.backend = MockPhase4SupabaseBackend()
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

        self.alice = self.backend.seed_user("alice@phase4.test", "AlicePass123!", "Alice Investigator")
        self.bob = self.backend.seed_user("bob@phase4.test", "BobPass123!", "Bob Peer")

        now = time.time()
        self.alice_dev_id = str(uuid.uuid4())
        self.backend.devices[self.alice_dev_id] = {
            "id": self.alice_dev_id,
            "owner_id": self.alice["id"],
            "agent_device_id": "bb-alice-p4-01",
            "label": "Alice-Forensic-Host",
            "hostname_hash": "1122334455667788",
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
            "last_seen_at": epoch_to_iso_utc(now - 30),
            "created_at": epoch_to_iso_utc(now - 86400),
        }

        self.alice_inc_id = str(uuid.uuid4())
        self.backend.incidents[self.alice_inc_id] = {
            "id": self.alice_inc_id,
            "owner_id": self.alice["id"],
            "device_id": self.alice_dev_id,
            "local_incident_id": "INC-20261210-163000-F00D",
            "occurred_at": epoch_to_iso_utc(now - 600),
            "title": "OBSERVED PROCESS EXIT: postgres.exe",
            "severity": "WARN",
            "category": "APPLICATION",
            "summary": "Watched process postgres.exe disappeared between polls.",
            "verification_status": "OBSERVED",
            "classification": "OBSERVED_PROCESS_TERMINATION",
            "incident_type": "PROCESS_TERMINATED",
            "received_at": epoch_to_iso_utc(now - 590),
        }
        self.backend.incident_events[self.alice_inc_id] = [
            {
                "event_order": 0,
                "offset_seconds": -30,
                "event_time": "16:29:30",
                "category": "TELEMETRY",
                "severity": "INFO",
                "message": "Baseline CPU 18%, RAM 55%",
            },
            {
                "event_order": 1,
                "offset_seconds": 0,
                "event_time": "16:30:00",
                "category": "APPLICATION",
                "severity": "WARN",
                "message": "Watched process postgres.exe exited",
            },
        ]
        self.backend.incident_snapshots[self.alice_inc_id] = {
            "incident_id": self.alice_inc_id,
            "owner_id": self.alice["id"],
            "device_id": self.alice_dev_id,
            "window_seconds": 300,
            "sample_count": 2,
            "cpu_peak": 44.0,
            "memory_peak": 62.0,
            "disk_peak": 50.0,
            "duration_seconds": 30,
            "telemetry_series": [
                {"offset_seconds": -30, "timestamp": now - 630, "cpu_percent": 18.0, "memory_percent": 55.0, "disk_percent": 50.0, "net_sent": 100, "net_recv": 200, "processes": [{"pid": 900, "name": "postgres.exe", "cpu": 12.0, "mem": 25.0}]},
                {"offset_seconds": 0, "timestamp": now - 600, "cpu_percent": 44.0, "memory_percent": 62.0, "disk_percent": 50.0, "net_sent": 500, "net_recv": 900, "processes": []},
            ],
            "relationship_map": {
                "nodes": [
                    {"id": "n1", "label": "PROC: postgres.exe", "category": "APPLICATION", "severity": "WARN"},
                    {"id": "n_end", "label": "PROCESS TERMINATED", "category": "APPLICATION", "severity": "WARN"},
                ],
                "links": [{"source": "n1", "target": "n_end", "label": "Observed disappearance"}],
            },
            "detection_context": {"watched_process": "postgres.exe", "secret_token": "NEVER_LEAK_ME"},
        }

        # Plant a simulated record in mock backend to verify defense-in-depth blocking
        self.sim_inc_id = str(uuid.uuid4())
        self.backend.incidents[self.sim_inc_id] = {
            "id": self.sim_inc_id,
            "owner_id": self.alice["id"],
            "device_id": self.alice_dev_id,
            "local_incident_id": "SIM-20261210-9999",
            "occurred_at": epoch_to_iso_utc(now - 100),
            "title": "SIMULATED CRASH",
            "severity": "CRITICAL",
            "category": "SIMULATION",
            "summary": "Should never appear in cloud UI.",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "SIMULATED",
        }

    def tearDown(self):
        self.tmpdir.cleanup()

    def _login(self, client, email, password):
        html = client.get("/auth/login").get_data(as_text=True)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        pre_csrf = m.group(1)
        res = client.post(
            "/auth/login",
            data={"csrf_token": pre_csrf, "email": email, "password": password},
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)
        with client.session_transaction() as sess:
            post_csrf = sess["csrf_token"]
        return pre_csrf, post_csrf

    def test_auth_protection_security_headers_and_csrf_rotation(self):
        anon = self.flask_app.test_client()
        # Investigation page redirects to login
        r_page = anon.get(f"/cloud/incidents/{self.alice_inc_id}")
        self.assertEqual(r_page.status_code, 302)
        self.assertIn("/auth/login", r_page.headers.get("Location", ""))

        # Detail & report endpoints require auth (401)
        for ep in (
            f"/api/cloud/incidents/{self.alice_inc_id}",
            f"/api/cloud/incidents/{self.alice_inc_id}/report.json",
            f"/api/cloud/incidents/{self.alice_inc_id}/report.pdf",
        ):
            r = anon.get(ep)
            self.assertEqual(r.status_code, 401, f"Expected 401 on {ep}")
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(r.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("no-store", r.headers.get("Cache-Control", ""))

        # Login rotates CSRF token (session fixation protection)
        alice_client = self.flask_app.test_client()
        pre_csrf, post_csrf = self._login(alice_client, "alice@phase4.test", "AlicePass123!")
        self.assertNotEqual(pre_csrf, post_csrf)

    def test_investigation_reports_search_filters_and_cross_account_isolation(self):
        alice_c = self.flask_app.test_client()
        bob_c = self.flask_app.test_client()
        self._login(alice_c, "alice@phase4.test", "AlicePass123!")
        self._login(bob_c, "bob@phase4.test", "BobPass123!")

        # 1. Alice renders dedicated investigation page
        pg = alice_c.get(f"/cloud/incidents/{self.alice_inc_id}")
        self.assertEqual(pg.status_code, 200)
        html = pg.get_data(as_text=True)
        self.assertIn("CLOUD FIVE-MINUTE TIME MACHINE PLAYBACK", html)
        self.assertIn("DETERMINISTIC FORENSIC ANALYSIS", html)
        self.assertIn("INTERACTIVE EVENT RELATIONSHIP MAP", html)
        self.assertIn("EXPORT PDF REPORT", html)

        # 2. Alice fetches enriched reconstruction JSON
        det = alice_c.get(f"/api/cloud/incidents/{self.alice_inc_id}")
        self.assertEqual(det.status_code, 200)
        djson = det.get_json()
        self.assertEqual(djson["incident"]["verification_status"], "OBSERVED")
        self.assertEqual(djson["device"]["label"], "Alice-Forensic-Host")
        self.assertIn("reconstruction", djson)
        self.assertNotIn("NEVER_LEAK_ME", json.dumps(djson))

        # 3. Alice downloads JSON & PDF forensic reports
        rj = alice_c.get(f"/api/cloud/incidents/{self.alice_inc_id}/report.json")
        self.assertEqual(rj.status_code, 200)
        self.assertIn("attachment; filename=", rj.headers.get("Content-Disposition", ""))
        self.assertEqual(rj.get_json()["incident"]["local_incident_id"], "INC-20261210-163000-F00D")
        self.assertNotIn("NEVER_LEAK_ME", rj.get_data(as_text=True))

        rp = alice_c.get(f"/api/cloud/incidents/{self.alice_inc_id}/report.pdf")
        self.assertEqual(rp.status_code, 200)
        self.assertEqual(rp.mimetype, "application/pdf")
        self.assertIn(".pdf", rp.headers.get("Content-Disposition", ""))
        self.assertTrue(rp.data.startswith(b"%PDF-1.4\n"))
        self.assertNotIn(b"NEVER_LEAK_ME", rp.data)

        # 4. Simulated incident is blocked in list, detail, JSON report, and PDF report
        lst = alice_c.get("/api/cloud/incidents").get_json()["incidents"]
        self.assertEqual([i["id"] for i in lst], [self.alice_inc_id])
        self.assertEqual(alice_c.get(f"/api/cloud/incidents/{self.sim_inc_id}").status_code, 404)
        self.assertEqual(alice_c.get(f"/api/cloud/incidents/{self.sim_inc_id}/report.json").status_code, 404)
        self.assertEqual(alice_c.get(f"/api/cloud/incidents/{self.sim_inc_id}/report.pdf").status_code, 404)

        # 5. Search, classification, date filters, and safe filter sanitization
        r_search = alice_c.get("/api/cloud/incidents?q=postgres&classification=OBSERVED_PROCESS_TERMINATION&severity=WARN")
        self.assertEqual(r_search.status_code, 200)
        self.assertEqual(len(r_search.get_json()["incidents"]), 1)

        r_miss = alice_c.get("/api/cloud/incidents?q=nonexistent_term")
        self.assertEqual(len(r_miss.get_json()["incidents"]), 0)

        # Filter injection metacharacters must be stripped before reaching PostgREST `or=`
        alice_c.get("/api/cloud/incidents?q=postgres),id.neq.0,(")
        decoded_q = urllib.parse.unquote(self.backend.last_incidents_query)
        self.assertNotIn("postgres),id.neq.0", decoded_q)

        # Malformed UUID returns clean 404 instead of 400 Postgres error
        self.assertEqual(alice_c.get("/api/cloud/incidents/not-a-valid-uuid").status_code, 404)

        # 6. Cross-account isolation: Bob CANNOT inspect or export Alice's incident or reports
        self.assertEqual(bob_c.get("/api/cloud/incidents").get_json()["incidents"], [])
        self.assertEqual(bob_c.get(f"/api/cloud/incidents/{self.alice_inc_id}").status_code, 404)
        self.assertEqual(bob_c.get(f"/api/cloud/incidents/{self.alice_inc_id}/report.json").status_code, 404)
        self.assertEqual(bob_c.get(f"/api/cloud/incidents/{self.alice_inc_id}/report.pdf").status_code, 404)


class TestPhase4ForensicAuditRegressions(unittest.TestCase):
    """
    Regression suite covering every forensic accuracy and UI audit issue identified
    from real exported Phase 4 PDF and JSON reports.
    """

    def test_incident_timestamp_alignment_and_no_false_100_percent_coverage(self):
        # Exact real-world scenario: detected at 16:56:13Z, last recorded heartbeat at 16:53:55Z (138s gap)
        from cloud.dashboard import parse_iso_utc

        det_iso = "2026-12-10T16:56:13Z"
        hb_iso = "2026-12-10T16:53:55Z"
        det_ts = parse_iso_utc(det_iso)
        hb_ts = parse_iso_utc(hb_iso)
        self.assertEqual(round(det_ts - hb_ts), 138)

        # Legacy snapshot recorded 5 minutes ending at last heartbeat (16:48:56Z..16:53:55Z)
        # with legacy offset_seconds stored relative to hb_ts (-299..0)
        raw_series = [
            {
                "timestamp": hb_ts + off,
                "offset_seconds": off,
                "formatted_time": "22:23:55",  # stale local time string must be normalized to UTC
                "cpu_percent": 18.0,
                "memory_percent": 62.0,
                "disk_percent": 49.0,
                "net_sent": 512,
                "net_recv": 1024,
                "processes": [{"pid": 200, "name": "chrome.exe", "cpu": 4.2, "mem": 11.0}],
            }
            for off in [-299] + list(range(-298, 1, 2))
        ]

        raw_events = [
            {
                "event_order": 0,
                "offset_seconds": -299,
                "event_time": "22:18:56",
                "category": "TELEMETRY",
                "severity": "INFO",
                "message": "Window baseline recorded: CPU 18%, RAM 62%",
            },
            {
                "event_order": 1,
                "offset_seconds": 0,
                "event_time": "22:23:55",
                "category": "SYS.FAILURE",
                "severity": "WARN",
                "message": "Monitoring agent stopped without clean shutdown on the same boot session (telemetry gap: 138s).",
            },
        ]

        inc = {
            "id": str(uuid.uuid4()),
            "device_id": str(uuid.uuid4()),
            "local_incident_id": "INC-20261210-165613-GAP1",
            "occurred_at": det_iso,
            "title": "SUSPECTED UNEXPECTED MONITORING INTERRUPTION",
            "severity": "WARN",
            "category": "SYS.FAILURE",
            "summary": "Monitoring agent stopped without clean shutdown on the same boot session (telemetry gap: 138s).",
            "verification_status": "SUSPECTED",
            "classification": "SUSPECTED_INTERRUPTION",
            "incident_type": "AGENT_INTERRUPTION",
        }
        snap = {
            "window_seconds": 300,
            "sample_count": len(raw_series),
            "telemetry_series": raw_series,
            "detection_context": {
                "last_heartbeat": hb_ts,
                "observed_gap_seconds": 138.0,
            },
        }
        dev = {
            "id": inc["device_id"],
            "label": "Primary-Workstation",
            "agent_device_id": f"bb-{uuid.uuid4()}",
            "hostname_hash": "a1b2c3d4e5f67890" * 4,
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
        }

        recon = build_cloud_incident_reconstruction(inc, raw_events, snap, dev)
        self.assertIsNotNone(recon)

        # 1. Explicit forensic timestamps distinguish detection vs last heartbeat vs interruption onset
        ts = recon["timestamps"]
        self.assertEqual(ts["detection_time_utc"], det_iso)
        self.assertEqual(ts["last_recorded_heartbeat_utc"], hb_iso)
        self.assertEqual(ts["interruption_onset_utc"], hb_iso)
        self.assertEqual(ts["latest_sample_utc"], hb_iso)
        self.assertEqual(ts["missing_tail_seconds"], 138)

        # 2. Canonical offsets anchored to detection time (NOT falsely pinned to T-0s!)
        self.assertEqual(recon["telemetry_series"][-1]["offset_seconds"], -138)
        self.assertEqual(recon["telemetry_series"][-1]["timestamp_iso"], hb_iso)
        self.assertEqual(recon["telemetry_series"][-1]["formatted_time"], "16:53:55")
        # Full 5-min pre-heartbeat telemetry preserved (not truncated at -300s!)
        self.assertEqual(len(recon["telemetry_series"]), len(raw_series))
        self.assertEqual(recon["telemetry_series"][0]["offset_seconds"], -437)

        # 3. NEVER report 100% coverage of a detection-anchored window with a 138s blackout!
        cov = recon["coverage"]
        self.assertFalse(cov["is_complete"])
        self.assertNotEqual(cov["recording_status"], "COMPLETE")
        self.assertLess(cov["detection_window_coverage_percent"], 60.0)
        self.assertAlmostEqual(cov["detection_window_coverage_percent"], 54.0, delta=1.5)
        self.assertEqual(cov["missing_seconds"], 138)
        tail_gaps = [g for g in cov["missing_intervals"] if g["kind"] == "INTERRUPTION_GAP"]
        self.assertEqual(len(tail_gaps), 1)
        self.assertEqual(tail_gaps[0]["start_offset"], -138)
        self.assertEqual(tail_gaps[0]["end_offset"], 0)
        self.assertEqual(tail_gaps[0]["start_utc"], hb_iso)
        self.assertEqual(tail_gaps[0]["end_utc"], det_iso)

        # 4. Timeline events, JSON report, PDF report, and relationship map all share canonical timestamps
        tl = recon["timeline"]
        self.assertEqual(tl[0]["offset_seconds"], -437)
        self.assertEqual(tl[-1]["offset_seconds"], 0)
        self.assertEqual(tl[-1]["timestamp_iso"], det_iso)
        self.assertTrue(any(ev["offset_seconds"] == -138 and ev["timestamp_iso"] == hb_iso for ev in tl))

        json_rpt = build_forensic_json_report(recon)
        self.assertEqual(json_rpt["forensic_timestamps"]["detection_time_utc"], det_iso)
        self.assertEqual(json_rpt["forensic_timestamps"]["last_recorded_heartbeat_utc"], hb_iso)
        self.assertEqual(json_rpt["recording_coverage"]["detection_window_coverage_percent"], cov["detection_window_coverage_percent"])

        pdf_bytes = build_forensic_pdf_report(recon)
        pdf_text = _extract_pdf_text_streams(pdf_bytes)
        self.assertIn(det_iso, pdf_text)
        self.assertIn(hb_iso, pdf_text)
        self.assertIn("138s missing", pdf_text)
        self.assertIn("INCOMPLETE RECORDING NOTICE", pdf_text)

    def test_system_idle_process_pid_0_excluded_in_agent_and_cloud_reports(self):
        from agent.collector import SystemTelemetryCollector, is_idle_pseudo_process

        self.assertTrue(is_idle_pseudo_process(0, "System Idle Process"))
        self.assertTrue(is_idle_pseudo_process(0, "anything"))
        self.assertTrue(is_idle_pseudo_process(99, "System Idle Process"))
        self.assertFalse(is_idle_pseudo_process(1234, "python.exe"))

        # Live local collector must never return PID 0 / System Idle Process
        sample = SystemTelemetryCollector(top_process_limit=8).collect()
        for p in sample["processes"]:
            self.assertNotEqual(p["pid"], 0)
            self.assertNotIn("idle", p["name"].lower())

        # Retroactive filtering on already-stored cloud snapshot + stored relationship_map
        anchor = 1796900000.0
        recon = build_cloud_incident_reconstruction(
            incident={
                "id": str(uuid.uuid4()),
                "device_id": str(uuid.uuid4()),
                "local_incident_id": "INC-IDLE-CHECK",
                "occurred_at": epoch_to_iso_utc(anchor),
                "title": "SUSPECTED UNEXPECTED MONITORING INTERRUPTION",
                "severity": "WARN",
                "category": "SYS.FAILURE",
                "summary": "Idle process must not be blamed.",
                "verification_status": "SUSPECTED",
                "classification": "SUSPECTED_INTERRUPTION",
                "incident_type": "AGENT_INTERRUPTION",
            },
            events=[],
            snapshot={
                "window_seconds": 300,
                "telemetry_series": [
                    {
                        "timestamp": anchor - 10,
                        "cpu_percent": 15.0,
                        "memory_percent": 50.0,
                        "disk_percent": 40.0,
                        "processes": [
                            {"pid": 0, "name": "System Idle Process", "cpu": 95.4, "mem": 0.0, "status": "running"},
                            {"pid": 4100, "name": "python.exe", "cpu": 4.1, "mem": 2.2, "status": "running"},
                        ],
                    },
                    {
                        "timestamp": anchor - 5,
                        "cpu_percent": 16.0,
                        "memory_percent": 50.0,
                        "disk_percent": 40.0,
                        "processes": [
                            {"pid": 0, "name": "System Idle Process", "cpu": 94.8, "mem": 0.0, "status": "running"},
                            {"pid": 4100, "name": "python.exe", "cpu": 3.9, "mem": 2.2, "status": "running"},
                        ],
                    },
                ],
                "relationship_map": {
                    "nodes": [
                        {"id": "n1", "label": "PROC: System Idle Pr", "category": "APPLICATION", "severity": "WARN"},
                        {"id": "n_end", "label": "AGENT INTERRUPTION", "category": "SYS.FAILURE", "severity": "WARN"},
                    ],
                    "links": [{"source": "n1", "target": "n_end", "label": "Top active process"}],
                },
            },
        )
        self.assertIsNotNone(recon)
        # No sample retains PID 0
        for s in recon["telemetry_series"]:
            self.assertTrue(all(p["pid"] != 0 and "idle" not in p["name"].lower() for p in s["processes"]))
        # Top processes, correlations, suspected factors, and relationship map exclude System Idle Process
        top_names = [p["name"].lower() for p in recon["analysis"]["top_processes"]]
        self.assertEqual(top_names, ["python.exe"])
        self.assertFalse(any("idle" in c["summary"].lower() for c in recon["analysis"]["evidence_correlations"]))
        self.assertFalse(any("idle" in f["rationale"].lower() for f in recon["analysis"]["suspected_contributing_factors"]))
        self.assertFalse(any("idle" in n["label"].lower() for n in recon["relationship_map"]["nodes"]))
        self.assertGreater(recon["analysis"]["idle_processes_excluded"], 0)

    def test_multi_pid_process_cpu_aggregation_avg_never_exceeds_peak(self):
        anchor = 1796900000.0
        # Reproduce multi-PID python.exe scenario (2 PIDs in same sample: 6.2% + 5.6% = 11.8%)
        series = [
            {
                "timestamp": anchor - 20,
                "cpu_percent": 20.0,
                "memory_percent": 50.0,
                "disk_percent": 40.0,
                "processes": [
                    {"pid": 1001, "name": "python.exe", "cpu": 6.2, "mem": 3.0},
                    {"pid": 1002, "name": "python.exe", "cpu": 5.6, "mem": 2.5},
                ],
            },
            {
                "timestamp": anchor - 10,
                "cpu_percent": 15.0,
                "memory_percent": 50.0,
                "disk_percent": 40.0,
                "processes": [
                    {"pid": 1001, "name": "python.exe", "cpu": 4.0, "mem": 3.0},
                    {"pid": 1002, "name": "python.exe", "cpu": 2.0, "mem": 2.5},
                ],
            },
        ]
        recon = build_cloud_incident_reconstruction(
            incident={
                "id": str(uuid.uuid4()),
                "device_id": str(uuid.uuid4()),
                "local_incident_id": "INC-MULTIPID",
                "occurred_at": epoch_to_iso_utc(anchor),
                "title": "Multi-PID Process Audit",
                "severity": "INFO",
                "category": "RESOURCE",
                "summary": "Check multi-PID aggregation.",
                "verification_status": "SUSPECTED",
                "classification": "RESOURCE_ANOMALY",
                "incident_type": "SUSTAINED_CPU_ANOMALY",
            },
            snapshot={"window_seconds": 300, "telemetry_series": series},
        )
        top = recon["analysis"]["top_processes"]
        self.assertEqual(len(top), 1)
        py = top[0]
        self.assertEqual(py["name"], "python.exe")
        self.assertEqual(py["appearances"], 2)
        self.assertEqual(py["max_concurrent_pids"], 2)
        self.assertEqual(py["cpu_peak"], 11.8)
        self.assertEqual(py["cpu_avg"], 8.9)
        self.assertEqual(py["single_pid_cpu_peak"], 6.2)
        self.assertLessEqual(py["cpu_avg"], py["cpu_peak"])
        self.assertLessEqual(py["mem_avg"], py["mem_peak"])

    def test_network_delta_semantics_actual_elapsed_time_and_missing_values(self):
        anchor = 1796900000.0
        # Per-sample byte deltas (NOT cumulative counters!), including decreasing values,
        # fractional elapsed time (2.5s), an internal 25s gap, and explicit missing values (None).
        series = [
            {"timestamp": anchor - 30.5, "cpu_percent": 10.0, "memory_percent": 40.0, "net_sent": 4096, "net_recv": 8192},
            {"timestamp": anchor - 28.0, "cpu_percent": 10.0, "memory_percent": 40.0, "net_sent": 2048, "net_recv": 5120},  # dt = 2.5s
            {"timestamp": anchor - 27.0, "cpu_percent": 10.0, "memory_percent": 40.0, "net_sent": 1024, "net_recv": 2048},  # dt = 1.0s
            # 25s internal gap -> rate must NOT be calculated across gap
            {"timestamp": anchor - 2.0, "cpu_percent": 10.0, "memory_percent": 40.0, "net_sent": 8192, "net_recv": 4096},
            # Missing network fields -> must remain None, never fabricated as 0
            {"timestamp": anchor - 0.0, "cpu_percent": 10.0, "memory_percent": 40.0},
        ]
        recon = build_cloud_incident_reconstruction(
            incident={
                "id": str(uuid.uuid4()),
                "device_id": str(uuid.uuid4()),
                "local_incident_id": "INC-NETDELTA",
                "occurred_at": epoch_to_iso_utc(anchor),
                "title": "Network Delta Audit",
                "severity": "INFO",
                "category": "RESOURCE",
                "summary": "Verify per-sample network deltas and elapsed timing.",
                "verification_status": "SUSPECTED",
                "classification": "RESOURCE_ANOMALY",
                "incident_type": "SUSTAINED_CPU_ANOMALY",
            },
            snapshot={"window_seconds": 300, "telemetry_series": series},
        )
        norm = recon["telemetry_series"]
        # Sample 0: unknown prior elapsed duration -> None rate
        self.assertIsNone(norm[0]["net_sent_kbps"])
        self.assertIsNone(norm[0]["net_recv_kbps"])
        # Sample 1: dt = 2.5s -> 2048 / 2.5 / 1024 = 0.8 KB/s TX, 5120 / 2.5 / 1024 = 2.0 KB/s RX
        self.assertAlmostEqual(norm[1]["elapsed_seconds"], 2.5, places=2)
        self.assertAlmostEqual(norm[1]["net_sent_kbps"], 0.8, places=2)
        self.assertAlmostEqual(norm[1]["net_recv_kbps"], 2.0, places=2)
        # Sample 2: dt = 1.0s -> 1024 / 1.0 / 1024 = 1.0 KB/s TX, 2048 / 1.0 / 1024 = 2.0 KB/s RX
        self.assertAlmostEqual(norm[2]["net_sent_kbps"], 1.0, places=2)
        self.assertAlmostEqual(norm[2]["net_recv_kbps"], 2.0, places=2)
        # Sample 3: follows 25s gap -> None rate (never divided across gap)
        self.assertIsNone(norm[3]["net_sent_kbps"])
        self.assertIsNone(norm[3]["net_recv_kbps"])
        # Sample 4: missing values preserved as None
        self.assertIsNone(norm[4]["net_sent"])
        self.assertIsNone(norm[4]["net_recv"])
        self.assertIsNone(norm[4]["net_sent_kbps"])

        # Network summary sums byte deltas directly (NO double differencing!)
        net = recon["analysis"]["resource_summary"]["network"]
        self.assertEqual(net["semantics"], "per_sample_byte_delta")
        self.assertEqual(net["total_sent_bytes"], 4096 + 2048 + 1024 + 8192)
        self.assertEqual(net["total_recv_bytes"], 8192 + 5120 + 2048 + 4096)
        self.assertAlmostEqual(net["peak_tx_kbps"], 1.0, places=2)
        self.assertAlmostEqual(net["peak_rx_kbps"], 2.0, places=2)

    def test_pdf_identifier_layout_zero_overlap_and_export_button_contrast(self):
        anchor = 1796900000.0
        long_agent_id = f"bb-{uuid.uuid4()}"
        long_hash = "0123456789abcdef" * 4  # 64-char SHA-256 hex
        inc_uuid = str(uuid.uuid4())
        recon = build_cloud_incident_reconstruction(
            incident={
                "id": inc_uuid,
                "device_id": str(uuid.uuid4()),
                "local_incident_id": "INC-20261210-165613-OVLP",
                "occurred_at": epoch_to_iso_utc(anchor),
                "title": "PDF Layout Non-Overlap Audit",
                "severity": "WARN",
                "category": "SYS.FAILURE",
                "summary": "Verify full-length UUIDs and SHA-256 hashes never overlap in PDF.",
                "verification_status": "SUSPECTED",
                "classification": "SUSPECTED_INTERRUPTION",
                "incident_type": "AGENT_INTERRUPTION",
            },
            snapshot={"window_seconds": 300, "telemetry_series": []},
            device={
                "id": str(uuid.uuid4()),
                "label": "Workstation-Primary-LongLabel",
                "agent_device_id": long_agent_id,
                "hostname_hash": long_hash,
                "os_family": "Windows",
                "os_release": "11-24H2",
                "architecture": "AMD64",
                "cpu_count": 16,
                "status": "ACTIVE",
            },
        )
        pdf_bytes = build_forensic_pdf_report(recon)
        stream_text = _extract_pdf_text_streams(pdf_bytes)

        # Full identifiers must appear intact without truncation
        self.assertIn(inc_uuid, stream_text)
        self.assertIn(long_agent_id, stream_text)
        self.assertIn(long_hash, stream_text)

        # Parse every BT text placement command PER PAGE and verify zero horizontal overlap on any line
        tm_re = re.compile(
            r"BT /(F\d) ([0-9.]+) Tf [^T]+ 1 0 0 1 ([0-9.]+) ([0-9.]+) Tm \((.*)\) Tj ET"
        )
        page_streams = _extract_pdf_page_streams(pdf_bytes)
        self.assertGreaterEqual(len(page_streams), 1)
        for page_idx, page_stream in enumerate(page_streams, start=1):
            by_line = {}
            for font, size_s, x_s, y_s, raw_txt in tm_re.findall(page_stream):
                size = float(size_s)
                x = float(x_s)
                y = round(float(y_s), 1)
                unesc = raw_txt.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
                char_w = (0.60 if font in ("F3", "F4") else 0.50) * size
                est_w = len(unesc) * char_w
                by_line.setdefault(y, []).append((x, x + est_w, unesc))

            for y, boxes in by_line.items():
                if len(boxes) < 2:
                    continue
                boxes.sort(key=lambda b: b[0])
                for i in range(len(boxes) - 1):
                    left_end = boxes[i][1]
                    right_start = boxes[i + 1][0]
                    self.assertLessEqual(
                        left_end,
                        right_start + 2.0,
                        f"PDF text overlap on page {page_idx} at y={y}: '{boxes[i][2]}' ends at {left_end:.1f} > '{boxes[i+1][2]}' starts at {right_start:.1f}",
                    )

        # Verify high-contrast dark-forensic PDF export button CSS exists
        css_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "static",
            "css",
            "cloud_dashboard.css",
        )
        with open(css_path, "r", encoding="utf-8") as fh:
            css = fh.read()
        self.assertIn(".btn-primary-forensic", css)
        self.assertIn("a.btn-primary-forensic:visited", css)
        self.assertIn("background: #f59e0b;", css)
        self.assertIn("color: #090c10;", css)

    def test_sanitized_legacy_inc_165613_structure_full_pipeline_parity(self):
        """
        Regression test built from the actual legacy INC-20261210-165613-2F43 snapshot structure
        (sanitized): detection 2026-12-10T11:26:13.751+00:00 (16:56:13 IST), last heartbeat
        ~2026-12-10T11:23:55Z (16:53:55 IST), ~138s missing interval, legacy heartbeat-anchored
        offsets (-300..0), timezone-naive IST formatted_time strings ('16:48:55'..'16:53:55'),
        sub-0.5s concurrent-agent sample pairs, System Idle Process (PID 0), and dual-PID python.exe.
        """
        det_iso_raw = "2026-12-10T11:26:13.751+00:00"
        det_ts = 1796901973.751
        hb_ts = 1796901835.290222

        # Build realistic sanitized legacy series spanning [hb_ts - 299.5, hb_ts] with
        # ~2.5s cadence plus sub-0.5s duplicate-agent jitter pairs (like the real 116-sample snapshot)
        raw_series = []
        t = hb_ts - 299.524
        idx = 0
        while t < hb_ts - 1.0:
            off_legacy = int(round(t - hb_ts))
            # Timezone-naive IST HH:MM:SS string (+05:30) just like legacy agent/buffer.py produced
            ist_sec = int(t + 19800) % 86400
            naive_ist = f"{ist_sec // 3600:02d}:{(ist_sec % 3600) // 60:02d}:{ist_sec % 60:02d}"
            raw_series.append(
                {
                    "timestamp": round(t, 6),
                    "offset_seconds": off_legacy,
                    "formatted_time": naive_ist,
                    "cpu_percent": 25.0 + (idx % 10),
                    "memory_percent": 70.5,
                    "disk_percent": 72.0,
                    "net_sent": 4096,
                    "net_recv": 8192,
                    "processes": [
                        {"pid": 0, "name": "System Idle Process", "status": "running", "cpu": 75.0, "mem": 0.0},
                        {"pid": 27800, "name": "python.exe", "status": "running", "cpu": 6.1, "mem": 0.2},
                        {"pid": 32236, "name": "python.exe", "status": "running", "cpu": 6.0, "mem": 0.2},
                    ],
                }
            )
            # Inject occasional 0.18s concurrent-agent pair (reproducing 116 raw -> 97 int offsets)
            if idx % 7 == 0 and (t + 0.18) < hb_ts:
                raw_series.append(
                    {
                        "timestamp": round(t + 0.18, 6),
                        "offset_seconds": off_legacy,
                        "formatted_time": naive_ist,
                        "cpu_percent": 25.5,
                        "memory_percent": 70.5,
                        "disk_percent": 72.0,
                        "net_sent": 2048,
                        "net_recv": 4096,
                        "processes": [
                            {"pid": 0, "name": "System Idle Process", "status": "running", "cpu": 75.0, "mem": 0.0},
                            {"pid": 32236, "name": "python.exe", "status": "running", "cpu": 6.0, "mem": 0.2},
                        ],
                    }
                )
            t += 3.05
            idx += 1

        # Exact final heartbeat sample at 11:23:55Z (16:53:55 IST) with legacy offset_seconds=0
        raw_series.append(
            {
                "timestamp": hb_ts,
                "offset_seconds": 0,
                "formatted_time": "16:53:55",
                "cpu_percent": 23.0,
                "memory_percent": 70.4,
                "disk_percent": 72.0,
                "net_sent": 27026,
                "net_recv": 9682,
                "processes": [
                    {"pid": 0, "name": "System Idle Process", "status": "running", "cpu": 77.6, "mem": 0.0},
                    {"pid": 32236, "name": "python.exe", "status": "running", "cpu": 6.0, "mem": 0.2},
                ],
            }
        )

        raw_events = [
            {
                "event_order": 0,
                "offset_seconds": -300,
                "event_time": "16:48:55",
                "category": "TELEMETRY",
                "severity": "INFO",
                "message": "Window baseline recorded: CPU 29.9%, RAM 71.1%, Disk 72.0%",
            },
            {
                "event_order": 1,
                "offset_seconds": 0,
                "event_time": "16:53:55",
                "category": "SYS.FAILURE",
                "severity": "WARN",
                "message": "Monitoring agent stopped without clean shutdown on the same boot session (telemetry gap: 138s). Possible freeze, power sleep, or forced termination.",
            },
        ]

        inc_uuid = str(uuid.uuid4())
        dev_uuid = str(uuid.uuid4())
        inc_row = {
            "id": inc_uuid,
            "device_id": dev_uuid,
            "local_incident_id": "INC-20261210-165613-2F43",
            "occurred_at": det_iso_raw,
            "title": "SUSPECTED UNEXPECTED MONITORING INTERRUPTION",
            "severity": "WARN",
            "category": "SYS.FAILURE",
            "summary": "Monitoring agent stopped without clean shutdown on the same boot session (telemetry gap: 138s). Possible freeze, power sleep, or forced termination.",
            "verification_status": "SUSPECTED",
            "classification": "SUSPECTED_INTERRUPTION",
            "incident_type": "AGENT_INTERRUPTION",
        }
        dev_row = {
            "id": dev_uuid,
            "label": "Workstation-Audit",
            "agent_device_id": "bb-sanitized-0000-0000-0000-000000000001",
            "hostname_hash": "0123456789abcdef" * 4,
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
        }
        legacy_rel_map = {
            "title": "OBSERVED EVENT RELATIONSHIP GRAPH",
            "nodes": [
                {"id": "n1", "label": "PROC: System Idle Pr", "category": "APPLICATION", "severity": "WARN"},
                {"id": "n_end", "label": "AGENT INTERRUPTION", "category": "SYS.FAILURE", "severity": "WARN"},
            ],
            "links": [{"source": "n1", "target": "n_end", "label": "Top active process"}],
        }

        # Verify ALL 3 legacy variants (full, empty detection_context, and offset-only summary fallback)
        variants = [
            (
                "full",
                {
                    "window_seconds": 300,
                    "sample_count": len(raw_series),
                    "telemetry_series": raw_series,
                    "relationship_map": legacy_rel_map,
                    "detection_context": {
                        "last_heartbeat": hb_ts,
                        "observed_gap_seconds": 138.5,
                        "classification": "SUSPECTED_INTERRUPTION",
                    },
                },
            ),
            (
                "empty_detection_context",
                {
                    "window_seconds": 300,
                    "sample_count": len(raw_series),
                    "telemetry_series": raw_series,
                    "relationship_map": legacy_rel_map,
                    "detection_context": {},
                },
            ),
            (
                "offset_only_summary_fallback",
                {
                    "window_seconds": 300,
                    "sample_count": len(raw_series),
                    "telemetry_series": [{k: v for k, v in s.items() if k != "timestamp"} for s in raw_series],
                    "relationship_map": legacy_rel_map,
                    "detection_context": {},
                },
            ),
        ]

        for name, snap_variant in variants:
            with self.subTest(variant=name):
                recon = build_cloud_incident_reconstruction(inc_row, raw_events, snap_variant, dev_row)
                self.assertIsNotNone(recon)
                self.assertEqual(recon["engine_version"], "4.2")
                self.assertEqual(recon["coverage"]["recording_status"], "PARTIAL")
                self.assertFalse(recon["coverage"]["is_complete"])
                self.assertAlmostEqual(recon["coverage"]["detection_window_coverage_percent"], 54.0, delta=1.5)
                self.assertLessEqual(recon["window"]["timeline_start_offset"], -436)
                self.assertGreaterEqual(recon["window"]["timeline_start_offset"], -440)
                self.assertEqual(recon["coverage"]["latest_offset"], -138)
                self.assertEqual(recon["timestamps"]["detection_time_utc"], "2026-12-10T11:26:13.751Z")
                self.assertEqual(recon["timestamps"]["last_recorded_heartbeat_utc"], "2026-12-10T11:23:55Z")
                self.assertEqual(recon["timestamps"]["missing_tail_seconds"], 138)

                # Latest recorded sample MUST carry UTC '11:23:55' (NEVER IST '16:53:55'!) and NEVER sit at T-0s
                last_s = recon["telemetry_series"][-1]
                self.assertEqual(last_s["offset_seconds"], -138)
                self.assertEqual(last_s["timestamp_iso"], "2026-12-10T11:23:55Z")
                self.assertEqual(last_s["formatted_time"], "11:23:55")
                self.assertNotEqual(last_s["formatted_time"], "16:53:55")

                # No sample exists at T-0s
                self.assertFalse(any(s["offset_seconds"] == 0 for s in recon["telemetry_series"]))

                # JSON and PDF match reconstruction verbatim
                json_rpt = build_forensic_json_report(recon)
                pdf_text = _extract_pdf_text_streams(build_forensic_pdf_report(recon))
                self.assertEqual(json_rpt["recording_coverage"]["recording_status"], "PARTIAL")
                self.assertEqual(
                    json_rpt["recording_coverage"]["detection_window_coverage_percent"],
                    recon["coverage"]["detection_window_coverage_percent"],
                )
                self.assertIn("2026-12-10T11:26:13.751Z", pdf_text)
                self.assertIn("2026-12-10T11:23:55Z", pdf_text)
                self.assertIn("PARTIAL", pdf_text)
                self.assertFalse(any("idle" in p["name"].lower() for p in json_rpt["deterministic_analysis"]["top_processes"]))
                self.assertFalse(any("idle" in n["label"].lower() for n in json_rpt["relationship_map"]["nodes"]))
                self.assertNotIn("PROC: System Idle", pdf_text)

        # End-to-end Flask API verification using the real Flask app & routes
        with tempfile.TemporaryDirectory() as tmpdir:
            backend = MockPhase4SupabaseBackend()
            user = backend.seed_user("audit@phase4.test", "AuditPass123!", "Auditor")
            backend.devices[dev_uuid] = dict(dev_row, owner_id=user["id"])
            backend.incidents[inc_uuid] = dict(inc_row, owner_id=user["id"])
            backend.incident_events[inc_uuid] = raw_events
            backend.incident_snapshots[inc_uuid] = dict(variants[0][1], incident_id=inc_uuid, owner_id=user["id"], device_id=dev_uuid)

            cfg = CloudConfig(
                supabase_url="https://mockproj.supabase.co",
                supabase_publishable_key="sb_publishable_mock_key",
                app_base_url="http://127.0.0.1:5000",
                app_mode="local",
                force_https=False,
            )
            client_sb = SupabaseClient(config=cfg, transport=backend.transport)
            flask_app = app_module.create_app(
                db_path=os.path.join(tmpdir, "audit_e2e.db"),
                cloud_client=client_sb,
                app_mode="local",
            )
            tc = flask_app.test_client()
            login_html = tc.get("/auth/login").get_data(as_text=True)
            csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html).group(1)
            tc.post("/auth/login", data={"csrf_token": csrf, "email": "audit@phase4.test", "password": "AuditPass123!"})

            api_res = tc.get(f"/api/cloud/incidents/{inc_uuid}")
            self.assertEqual(api_res.status_code, 200)
            api_data = api_res.get_json()
            self.assertEqual(api_data["reconstruction_engine_version"], "4.2")
            self.assertEqual(api_data["reconstruction"]["coverage"]["recording_status"], "PARTIAL")
            self.assertAlmostEqual(api_data["reconstruction"]["coverage"]["detection_window_coverage_percent"], 54.0, delta=1.5)
            self.assertEqual(api_data["reconstruction"]["coverage"]["latest_offset"], -138)
            self.assertEqual(api_data["snapshot"]["telemetry_series"][-1]["offset_seconds"], -138)
            self.assertEqual(api_data["snapshot"]["telemetry_series"][-1]["formatted_time"], "11:23:55")

    def test_independent_leading_internal_trailing_and_interruption_gaps(self):
        """
        Independently verifies LEADING_UNRECORDED, INTERNAL_GAP, TRAILING_UNRECORDED,
        and INTERRUPTION_GAP detection, including the exact sparse 4-sample disposable
        live fixture ([2s, 28s, 10s] deltas) whose 28s internal gap previously skewed
        median cadence to 10s and raised gap_threshold to 40s.
        """
        anchor = 1796901973.751
        base_inc = {
            "id": str(uuid.uuid4()),
            "device_id": str(uuid.uuid4()),
            "local_incident_id": "INC-GAP-MATRIX",
            "occurred_at": "2026-12-10T11:26:13.751+00:00",
            "title": "SUSPECTED RESOURCE AUDIT CHECK (91.5%)",
            "severity": "WARN",
            "category": "RESOURCE",
            "summary": "Gap verification scenario.",
            "verification_status": "SUSPECTED",
            "classification": "RESOURCE_ANOMALY",
            "incident_type": "SUSTAINED_CPU_ANOMALY",
        }

        def make_sample(off, net_sent=2048, net_recv=4096):
            return {
                "offset_seconds": off,
                "timestamp": anchor + off,
                "cpu_percent": 35.0,
                "memory_percent": 60.0,
                "disk_percent": 48.0,
                "net_sent": net_sent,
                "net_recv": net_recv,
                "processes": [{"pid": 101, "name": "audit_proc", "cpu": 20.0, "mem": 12.0}],
            }

        # 1. Exact disposable live Phase 4 fixture: 4 samples at -40, -38, -10, 0 (deltas 2s, 28s, 10s)
        live_fixture_series = [
            make_sample(-40, 1000, 2000),
            make_sample(-38, 3048, 6096),
            make_sample(-10, 4000, 8000),
            make_sample(0, 5024, 10048),
        ]
        r_live = build_cloud_incident_reconstruction(
            base_inc, [], {"window_seconds": 300, "telemetry_series": live_fixture_series}
        )
        self.assertFalse(r_live["coverage"]["is_complete"])
        live_gaps = r_live["coverage"]["missing_intervals"]
        self.assertEqual([g["kind"] for g in live_gaps], ["LEADING_UNRECORDED", "INTERNAL_GAP"])
        self.assertEqual(live_gaps[0]["duration_seconds"], 260)
        self.assertEqual(live_gaps[1]["duration_seconds"], 28)
        # Sample immediately after the 28s internal gap (-10) must NOT compute a bogus rate across the gap
        post_gap = next(s for s in r_live["telemetry_series"] if s["offset_seconds"] == -10)
        self.assertIsNone(post_gap["net_sent_kbps"])
        self.assertIsNone(post_gap["net_recv_kbps"])

        # 2. Leading gap ONLY (-120..0 at 2s cadence)
        r_lead = build_cloud_incident_reconstruction(
            base_inc, [], {"window_seconds": 300, "telemetry_series": [make_sample(o) for o in range(-120, 1, 2)]}
        )
        self.assertEqual([g["kind"] for g in r_lead["coverage"]["missing_intervals"]], ["LEADING_UNRECORDED"])
        self.assertEqual(r_lead["coverage"]["missing_intervals"][0]["duration_seconds"], 180)

        # 3. Internal gap ONLY (-300..-180 and -150..0 at 2s cadence -> 30s internal gap)
        internal_offsets = list(range(-300, -179, 2)) + list(range(-150, 1, 2))
        r_int = build_cloud_incident_reconstruction(
            base_inc, [], {"window_seconds": 300, "telemetry_series": [make_sample(o) for o in internal_offsets]}
        )
        self.assertEqual([g["kind"] for g in r_int["coverage"]["missing_intervals"]], ["INTERNAL_GAP"])
        self.assertEqual(r_int["coverage"]["missing_intervals"][0]["duration_seconds"], 30)

        # 4. Trailing gap ONLY (-300..-46 at 2s cadence on non-interruption resource anomaly)
        r_trail = build_cloud_incident_reconstruction(
            base_inc, [], {"window_seconds": 300, "telemetry_series": [make_sample(o) for o in range(-300, -45, 2)]}
        )
        self.assertEqual([g["kind"] for g in r_trail["coverage"]["missing_intervals"]], ["TRAILING_UNRECORDED"])
        self.assertEqual(r_trail["coverage"]["missing_intervals"][0]["duration_seconds"], 46)

        # 5. Interruption gap ONLY (5-min pre-heartbeat ending 138s prior to detection)
        int_inc = dict(
            base_inc,
            classification="SUSPECTED_INTERRUPTION",
            incident_type="AGENT_INTERRUPTION",
            summary="Monitoring agent stopped without clean shutdown (telemetry gap: 138s).",
        )
        hb_ts = anchor - 138.46
        pre_hb_series = [
            {
                "offset_seconds": off,
                "timestamp": hb_ts + off,
                "cpu_percent": 22.0,
                "memory_percent": 68.0,
                "disk_percent": 72.0,
                "net_sent": 1024,
                "net_recv": 2048,
                "processes": [],
            }
            for off in range(-300, 1, 2)
        ]
        r_intr = build_cloud_incident_reconstruction(
            int_inc,
            [],
            {
                "window_seconds": 300,
                "telemetry_series": pre_hb_series,
                "detection_context": {"last_heartbeat": hb_ts, "observed_gap_seconds": 138.5},
            },
        )
        self.assertEqual([g["kind"] for g in r_intr["coverage"]["missing_intervals"]], ["INTERRUPTION_GAP"])
        self.assertEqual(r_intr["coverage"]["missing_intervals"][0]["duration_seconds"], 138)
        self.assertAlmostEqual(r_intr["coverage"]["detection_window_coverage_percent"], 54.0, delta=1.0)

    def test_pdf_header_no_truncation_and_section6_never_orphaned(self):
        """
        Verifies:
        1. Full Report ID, Incident ID, Device Label, Classification, and Generated UTC timestamp
           render untruncated inside the PDF header banner without overflowing right margin.
        2. Section 6 heading ('6. ANALYSIS LIMITATIONS & FORENSIC INTEGRITY NOTICE') and its
           callout box ('EVIDENCE BOUNDARIES & LIMITATIONS') ALWAYS appear on the same PDF page
           across varying document lengths (no orphaned Section 6 heading across page breaks).
        """
        anchor = 1796901973.751
        gen_ts = 1796905200.0
        local_id = "INC-20261210-165613-2F43"
        dev_label = "Primary-Laptop-Forensic-Workstation"
        inc = {
            "id": str(uuid.uuid4()),
            "device_id": str(uuid.uuid4()),
            "local_incident_id": local_id,
            "occurred_at": "2026-12-10T11:26:13.751+00:00",
            "title": "SUSPECTED UNEXPECTED MONITORING INTERRUPTION ON PRIMARY LAPTOP",
            "severity": "WARN",
            "category": "SYS.FAILURE",
            "summary": "Monitoring agent stopped without clean shutdown (telemetry gap: 138s).",
            "verification_status": "SUSPECTED",
            "classification": "SUSPECTED_INTERRUPTION",
            "incident_type": "AGENT_INTERRUPTION",
        }
        dev = {
            "id": inc["device_id"],
            "label": dev_label,
            "agent_device_id": f"bb-{uuid.uuid4()}",
            "hostname_hash": "0123456789abcdef" * 4,
            "os_family": "Windows",
            "os_release": "11",
            "architecture": "AMD64",
            "cpu_count": 8,
            "status": "ACTIVE",
        }
        series = [
            {
                "timestamp": anchor - 138 - off,
                "cpu_percent": 24.0,
                "memory_percent": 70.0,
                "disk_percent": 72.0,
                "net_sent": 1024,
                "net_recv": 2048,
                "processes": [{"pid": 1001, "name": "python.exe", "cpu": 6.1, "mem": 0.4}],
            }
            for off in range(0, 60, 2)
        ]

        # Sweep varying event counts so Section 6 falls at every possible vertical Y near page bottom
        for event_count in (0, 2, 5, 8, 12, 16, 20, 25):
            events = [
                {
                    "event_order": i,
                    "offset_seconds": -300 + i * 10,
                    "event_time": "11:20:00",
                    "category": "TELEMETRY",
                    "severity": "INFO" if i % 3 else "WARN",
                    "message": f"Recorded chronological diagnostic event #{i} for pagination check.",
                }
                for i in range(event_count)
            ]
            recon = build_cloud_incident_reconstruction(
                inc,
                events,
                {
                    "window_seconds": 300,
                    "telemetry_series": series,
                    "detection_context": {"last_heartbeat": anchor - 138.0, "observed_gap_seconds": 138.0},
                },
                dev,
            )
            pdf_bytes = build_forensic_pdf_report(recon, generated_at_ts=gen_ts)
            pages = _extract_pdf_page_streams(pdf_bytes)

            # 1. Header banner on Page 1 contains complete untruncated metadata
            page1 = pages[0]
            self.assertIn(f"CLD-RPT-{local_id}-{int(gen_ts)}", page1)
            self.assertIn(local_id, page1)
            self.assertIn(dev_label, page1)
            self.assertIn(r"SUSPECTED \(SUSPECTED_INTERRUPTION\)", page1)
            self.assertIn(epoch_to_iso_utc(gen_ts), page1)
            # Verify no banner text overflows the right edge of the banner box (x=555.0)
            for font_name, fsize_s, x_s, y_s, raw_txt in re.findall(
                r"BT /(F\d) ([0-9.]+) Tf [0-9. ]+ rg 1 0 0 1 ([0-9.]+) ([0-9.]+) Tm \((.*?)\) Tj ET",
                page1,
            ):
                y_pos = float(y_s)
                if y_pos >= 715.0:
                    unesc = raw_txt.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
                    char_factor = 0.60 if font_name in ("F3", "F4") else 0.56
                    est_right = float(x_s) + len(unesc) * float(fsize_s) * char_factor
                    self.assertLessEqual(
                        est_right,
                        555.0,
                        f"Header banner text overflowed right edge: {unesc!r} -> {est_right:.1f}",
                    )

            # 2. Section 6 heading and its callout box MUST be on the exact same page (no orphan!)
            sec6_pages = [idx for idx, p in enumerate(pages) if "6. ANALYSIS LIMITATIONS" in p]
            box_pages = [idx for idx, p in enumerate(pages) if "EVIDENCE BOUNDARIES & LIMITATIONS" in p]
            self.assertEqual(len(sec6_pages), 1, f"Missing Section 6 heading for event_count={event_count}")
            self.assertEqual(len(box_pages), 1, f"Missing Section 6 box for event_count={event_count}")
            self.assertEqual(
                sec6_pages[0],
                box_pages[0],
                f"Orphaned Section 6 heading on page {sec6_pages[0]+1} while box landed on page {box_pages[0]+1} (event_count={event_count})",
            )


if __name__ == "__main__":
    unittest.main()
