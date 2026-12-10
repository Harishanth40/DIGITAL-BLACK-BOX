r"""
Optional LIVE Supabase Phase 4 Cloud Incident Investigation, Report, & Cross-Account Isolation Test.

SKIPPED BY DEFAULT so routine automated test runs never touch your hosted Supabase project.
Does NOT modify `.env` or `data/device_credentials.json`.
Does NOT intentionally crash the host computer.
Uses ONLY an authorized disposable test device stored in a temporary directory and cleans up
both the test incident and disposable device afterward.

Run explicitly in Windows PowerShell:

    $env:RUN_LIVE_SUPABASE_TESTS = "1"
    $env:LIVE_TEST_EMAIL_A = "account-a@example.com"
    $env:LIVE_TEST_PASSWORD_A = "..."
    $env:LIVE_TEST_EMAIL_B = "account-b@example.com"
    $env:LIVE_TEST_PASSWORD_B = "..."
    .\.venv\Scripts\python.exe -m unittest tests.test_phase4_live_supabase_optional -v
"""

import os
import re
import tempfile
import time
import unittest
import uuid

import app as app_module
from agent.credentials import DeviceCredentialStore
from cloud.config import CloudConfig
from cloud.reconstruction import build_cloud_incident_reconstruction
from cloud.reports import build_forensic_json_report, build_forensic_pdf_report
from cloud.supabase_client import SupabaseClient

RUN_LIVE = os.environ.get("RUN_LIVE_SUPABASE_TESTS", "0").strip() == "1"


@unittest.skipUnless(
    RUN_LIVE,
    "Live Supabase Phase 4 integration test is skipped by default (set RUN_LIVE_SUPABASE_TESTS=1 to run).",
)
class TestPhase4LiveSupabaseIncidentIsolation(unittest.TestCase):
    def setUp(self):
        self.cfg = CloudConfig.from_env(load_dotenv=True)
        if not self.cfg.is_configured:
            self.skipTest("SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY must be configured in .env.")
        self.client = SupabaseClient(self.cfg)

    def _flask_login(self, test_client, email, password):
        html = test_client.get("/auth/login").get_data(as_text=True)
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(m)
        res = test_client.post(
            "/auth/login",
            data={"csrf_token": m.group(1), "email": email, "password": password},
            follow_redirects=False,
        )
        self.assertEqual(res.status_code, 302)

    def test_live_incident_reconstruction_reports_and_cross_account_isolation(self):
        email_a = os.environ.get("LIVE_TEST_EMAIL_A", "").strip()
        pass_a = os.environ.get("LIVE_TEST_PASSWORD_A", "")
        email_b = os.environ.get("LIVE_TEST_EMAIL_B", "").strip()
        pass_b = os.environ.get("LIVE_TEST_PASSWORD_B", "")
        if not (email_a and pass_a and email_b and pass_b):
            self.skipTest(
                "Set LIVE_TEST_EMAIL_A/PASSWORD_A and LIVE_TEST_EMAIL_B/PASSWORD_B to run Phase 4 live verification."
            )

        sess_a = self.client.sign_in_with_password(email_a, pass_a)
        sess_b = self.client.sign_in_with_password(email_b, pass_b)
        tok_a = sess_a["access_token"]
        tok_b = sess_b["access_token"]

        with tempfile.TemporaryDirectory() as tmpdir:
            disposable_agent_id = f"bb-p4-disposable-{uuid.uuid4().hex[:12]}"
            cred_store = DeviceCredentialStore(os.path.join(tmpdir, "disposable_p4_creds.json"))

            # 1. Pair disposable device under Account A
            pc = self.client.create_pairing_code(tok_a, label="Disposable-Phase4-Audit", ttl_minutes=5)
            paired = self.client.pair_device(
                pairing_code=pc["pairing_code"],
                identity={
                    "device_id": disposable_agent_id,
                    "hostname_hash": "0011223344556677",
                    "os_family": "TestOS",
                    "os_release": "1.0",
                    "architecture": "x86_64",
                    "cpu_count": 4,
                },
                label="Disposable-Phase4-Audit",
            )
            cred_store.save(paired)
            dev_uuid = paired["device_uuid"]
            dev_secret = paired["device_secret"]

            created_incident_uuid = None
            try:
                # 2. Ingest a non-simulated real-schema test incident with partial window & gap
                now = time.time()
                local_inc_id = f"INC-P4AUDIT-{uuid.uuid4().hex[:8].upper()}"
                idem_key = f"inc:p4audit:{uuid.uuid4().hex[:16]}"
                incident_item = {
                    "idempotency_key": idem_key,
                    "payload_type": "INCIDENT",
                    "payload": {
                        "data": {
                            "id": local_inc_id,
                            "timestamp": now - 5,
                            "title": "SUSPECTED RESOURCE AUDIT CHECK (91.5%)",
                            "severity": "WARN",
                            "category": "RESOURCE",
                            "summary": "Disposable Phase 4 audit incident with intentional recording gap.",
                            "verification_status": "SUSPECTED",
                            "classification": "RESOURCE_ANOMALY",
                            "incident_type": "SUSTAINED_CPU_ANOMALY",
                            "fingerprint": f"{disposable_agent_id}:AUDIT",
                            "metrics_snapshot": {
                                "window_seconds": 300,
                                "sample_count": 4,
                                "cpu_peak": 91.5,
                                "memory_peak": 64.0,
                                "disk_peak": 48.0,
                                "duration_seconds": 40,
                                "history": [
                                    {"offset_seconds": -40, "timestamp": now - 45, "cpu_percent": 32.0, "memory_percent": 58.0, "disk_percent": 48.0, "net_sent": 1000, "net_recv": 2000, "processes": [{"pid": 101, "name": "audit_proc", "cpu": 20.0, "mem": 12.0}]},
                                    {"offset_seconds": -38, "timestamp": now - 43, "cpu_percent": 88.0, "memory_percent": 61.0, "disk_percent": 48.0, "net_sent": 3048, "net_recv": 6096, "processes": [{"pid": 101, "name": "audit_proc", "cpu": 75.0, "mem": 14.0}]},
                                    # Intentional 28s internal gap
                                    {"offset_seconds": -10, "timestamp": now - 15, "cpu_percent": 91.5, "memory_percent": 64.0, "disk_percent": 48.0, "net_sent": 4000, "net_recv": 8000, "processes": [{"pid": 101, "name": "audit_proc", "cpu": 82.0, "mem": 15.0}]},
                                    {"offset_seconds": 0, "timestamp": now - 5, "cpu_percent": 90.0, "memory_percent": 63.0, "disk_percent": 48.0, "net_sent": 5024, "net_recv": 10048, "processes": [{"pid": 101, "name": "audit_proc", "cpu": 80.0, "mem": 15.0}]},
                                ],
                            },
                            "timeline": [
                                {"offset": -38, "timestamp": "00:00:00", "category": "RESOURCE", "severity": "WARN", "event": "CPU exceeded 80%"},
                                {"offset": 0, "timestamp": "00:00:38", "category": "RESOURCE", "severity": "WARN", "event": "Sustained CPU threshold triggered"},
                            ],
                            "relationship_map": {
                                "nodes": [
                                    {"id": "n1", "label": "CPU 91.5%", "category": "RESOURCE", "severity": "WARN"},
                                    {"id": "n_end", "label": "CPU ANOMALY", "category": "RESOURCE", "severity": "WARN"},
                                ],
                                "links": [{"source": "n1", "target": "n_end", "label": "Observed near window"}],
                            },
                        }
                    },
                }

                status, _, ingest_body = self.client.ingest_batch(
                    self.cfg.ingest_endpoint, dev_secret, [incident_item]
                )
                self.assertEqual(status, 200, f"Ingest failed: {ingest_body}")
                self.assertIn(idem_key, ingest_body.get("acknowledged_keys", []))

                # 3. Locate ingested incident under Account A and verify reconstruction & reports
                inc_rows = self.client.list_incidents(tok_a, device_id=dev_uuid, limit=5)
                matched = [r for r in inc_rows if r.get("local_incident_id") == local_inc_id]
                self.assertEqual(len(matched), 1)
                created_incident_uuid = matched[0]["id"]

                detail_a = self.client.get_incident_detail(tok_a, created_incident_uuid)
                self.assertIsNotNone(detail_a)
                dev_a = self.client.get_device(tok_a, dev_uuid)
                recon = build_cloud_incident_reconstruction(
                    detail_a["incident"], detail_a["events"], detail_a["snapshot"], dev_a
                )
                self.assertIsNotNone(recon)
                self.assertFalse(recon["coverage"]["is_complete"])
                missing_intervals = recon["coverage"]["missing_intervals"]
                self.assertGreaterEqual(len(missing_intervals), 2)
                missing_kinds = {g["kind"] for g in missing_intervals}
                self.assertIn("LEADING_UNRECORDED", missing_kinds)
                self.assertIn("INTERNAL_GAP", missing_kinds)
                internal_gap = next(g for g in missing_intervals if g["kind"] == "INTERNAL_GAP")
                self.assertEqual(internal_gap["duration_seconds"], 28)

                # Direct report generation verification
                json_rpt = build_forensic_json_report(recon)
                pdf_rpt = build_forensic_pdf_report(recon)
                self.assertEqual(json_rpt["incident"]["local_incident_id"], local_inc_id)
                self.assertTrue(pdf_rpt.startswith(b"%PDF-1.4\n"))

                # 4. Cross-account isolation via both Supabase RLS AND Flask endpoints
                self.assertIsNone(self.client.get_incident_detail(tok_b, created_incident_uuid))
                self.assertEqual(
                    [r for r in self.client.list_incidents(tok_b, limit=25) if r.get("id") == created_incident_uuid],
                    [],
                )

                flask_app = app_module.create_app(
                    db_path=os.path.join(tmpdir, "live_p4_flask.db"),
                    cloud_client=self.client,
                )
                c_a = flask_app.test_client()
                c_b = flask_app.test_client()
                self._flask_login(c_a, email_a, pass_a)
                self._flask_login(c_b, email_b, pass_b)

                self.assertEqual(c_a.get(f"/api/cloud/incidents/{created_incident_uuid}").status_code, 200)
                self.assertEqual(c_a.get(f"/api/cloud/incidents/{created_incident_uuid}/report.json").status_code, 200)
                r_pdf_a = c_a.get(f"/api/cloud/incidents/{created_incident_uuid}/report.pdf")
                self.assertEqual(r_pdf_a.status_code, 200)
                self.assertTrue(r_pdf_a.data.startswith(b"%PDF-1.4\n"))

                # Account B MUST get 404 on incident detail, JSON report, and PDF report
                self.assertEqual(c_b.get(f"/api/cloud/incidents/{created_incident_uuid}").status_code, 404)
                self.assertEqual(c_b.get(f"/api/cloud/incidents/{created_incident_uuid}/report.json").status_code, 404)
                self.assertEqual(c_b.get(f"/api/cloud/incidents/{created_incident_uuid}/report.pdf").status_code, 404)
            finally:
                # Always clean up disposable incident and revoke disposable test device
                if created_incident_uuid:
                    try:
                        self.client.delete_incident(tok_a, created_incident_uuid)
                    except Exception:
                        pass
                try:
                    self.client.revoke_device(tok_a, dev_uuid, reason="Phase 4 live test cleanup")
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()
