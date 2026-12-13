import json
import os
import re
import sqlite3
import tempfile
import time
import unittest

import app as app_module
import database
from agent.buffer import RollingTelemetryBuffer
from agent.config import AgentConfig
from agent.detector import (
    VERIFICATION_CONFIRMED,
    VERIFICATION_OBSERVED,
    VERIFICATION_SUSPECTED,
    AnomalyDetector,
)
from agent.sync_buffer import OfflineSyncBuffer
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient


class TestPhase1AuditRegressions(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "audit_regressions.db")
        self.identity_file = os.path.join(self.tmpdir.name, "device_identity.json")
        # Explicitly isolate offline local workstation tests from APP_MODE / FORCE_HTTPS / .env
        isolated_client = SupabaseClient(
            CloudConfig(
                supabase_url="",
                supabase_publishable_key="",
                app_base_url="http://127.0.0.1:5000",
                app_mode="local",
                force_https=False,
            )
        )
        self.flask_app = app_module.create_app(
            db_path=self.db_path,
            cloud_client=isolated_client,
            app_mode="local",
        )
        self.client = self.flask_app.test_client()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_reconstruction_page_uses_empty_state_without_hardcoded_incident(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)

        # Empty state exists and active reconstruction container is hidden by default
        self.assertIn('id="reconstruction-empty-state"', html)
        self.assertIn('id="reconstruction-container" style="display: none;"', html)
        self.assertIn('id="btn-generate-report" disabled', html)

        # Hardcoded fake incident details must be completely removed
        self.assertNotIn("INCIDENT #0042", html)
        self.assertNotIn("20 SEP 2026", html)
        self.assertNotIn("APPLICATION FAILURE DETECTED", html)

    def test_no_duplicate_simulated_badges_in_frontend_templates_and_scripts(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "js", "core.js"), "r", encoding="utf-8") as fh:
            core_js = fh.read()
        with open(os.path.join(root, "static", "js", "app.js"), "r", encoding="utf-8") as fh:
            app_js = fh.read()
        with open(
            os.path.join(root, "static", "js", "reconstruction.js"), "r", encoding="utf-8"
        ) as fh:
            recon_js = fh.read()

        # Both core.js and app.js delegate badge rendering to CoreVisualizer.renderIncidentBadges
        self.assertIn("renderIncidentBadges(inc)", core_js)
        self.assertIn("CoreVisualizer.renderIncidentBadges(inc)", app_js)
        # Simulated branch returns only ONE SIMULATED badge (never origin-pill + verification-tag both saying SIMULATED)
        match = re.search(r"if\s*\(isSim\)\s*\{([^}]+)\}", core_js)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1).count("SIMULATED"), 2)  # class + text inside single span
        self.assertNotIn("origin-pill", match.group(1))

        # Reconstruction header hides verification tag when simulated so only SIMULATION MODE shows
        self.assertIn("if (verTag) verTag.style.display = 'none';", recon_js)

    def test_agent_connection_status_accurately_reflects_recent_telemetry(self):
        now = time.time()

        # 1. Stale legacy metrics only (3 hours old), no agent_state -> AWAITING_AGENT, stale metrics zeroed
        database.record_metric(
            89.0, 91.0, 55.0, 1000, 2000, [],
            timestamp=now - 10800,
            retention_seconds=0,
            db_path=self.db_path,
        )
        st1 = self.client.get("/api/status").get_json()
        self.assertEqual(st1["status"], "AWAITING_AGENT")
        self.assertFalse(st1["recording_active"])
        self.assertFalse(st1["telemetry_fresh"])
        self.assertTrue(st1["current_metrics"]["stale"])
        self.assertEqual(st1["current_metrics"]["cpu_percent"], 0.0)
        self.assertEqual(st1["buffer_samples"], 0)
        self.assertEqual(st1["uptime_seconds"], 0)

        # 2. Agent state ONLINE with fresh heartbeat, but latest metric is stale -> DEGRADED
        database.upsert_agent_state(
            device_id="bb-health-01",
            agent_version="1.0.0",
            boot_time=now - 5000,
            started_at=now - 120,
            last_heartbeat=now - 1,
            sampling_interval=1.0,
            buffer_window_seconds=300,
            clean_shutdown=False,
            status="ONLINE",
            db_path=self.db_path,
        )
        st2 = self.client.get("/api/status").get_json()
        self.assertEqual(st2["status"], "DEGRADED")
        self.assertFalse(st2["recording_active"])
        self.assertFalse(st2["agent_connected"])
        self.assertFalse(st2["telemetry_fresh"])
        self.assertTrue(st2["current_metrics"]["stale"])

        # 3. Fresh real telemetry arrives -> ONLINE // RECORDING with live values
        database.record_metric(
            42.5, 61.0, 48.0, 250, 500,
            [{"pid": 123, "name": "python.exe", "status": "running", "cpu": 4.0, "mem": 2.0}],
            timestamp=now - 1,
            device_id="bb-health-01",
            retention_seconds=300,
            db_path=self.db_path,
        )
        st3 = self.client.get("/api/status").get_json()
        self.assertEqual(st3["status"], "ONLINE")
        self.assertTrue(st3["recording_active"])
        self.assertTrue(st3["agent_connected"])
        self.assertTrue(st3["telemetry_fresh"])
        self.assertFalse(st3["current_metrics"]["stale"])
        self.assertAlmostEqual(st3["current_metrics"]["cpu_percent"], 42.5, places=1)
        self.assertGreaterEqual(st3["buffer_samples"], 1)
        self.assertGreater(st3["uptime_seconds"], 0)

        # 4. Agent performs clean shutdown right after fresh telemetry -> AGENT_OFFLINE
        database.mark_agent_shutdown(
            device_id="bb-health-01", clean=True, timestamp=now, db_path=self.db_path
        )
        st4 = self.client.get("/api/status").get_json()
        self.assertEqual(st4["status"], "AGENT_OFFLINE")
        self.assertFalse(st4["recording_active"])
        self.assertFalse(st4["agent_connected"])
        self.assertTrue(st4["current_metrics"]["stale"])

    def test_legacy_incident_compatibility_hash_ids_and_timestamp_consistency(self):
        inc_ts = 1789886304.0
        # Insert a legacy-shaped incident directly into SQLite (ID with '#', missing offset_seconds, empty formatted_time)
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            INSERT INTO incidents (
                id, timestamp, formatted_time, title, severity, category, summary,
                metrics_snapshot_json, timeline_json, relationship_map_json,
                device_id, is_simulated, verification_status, incident_type, fingerprint
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, '', '', '')
            """,
            (
                "#2645",
                inc_ts,
                "",
                "SIMULATED APPLICATION FAILURE (#0042 RECONSTRUCTION)",
                "CRITICAL",
                "SYS.FAILURE",
                "Legacy simulated incident payload.",
                json.dumps(
                    {
                        "cpu_peak": 98.2,
                        "memory_peak": 94.0,
                        "history": [
                            {
                                "timestamp": inc_ts - 60,
                                "formatted_time": "2026-09-20 12:07:24",
                                "cpu_percent": 62.0,
                                "memory_percent": 70.0,
                                "processes": [{"pid": 4812, "name": "worker.exe", "cpu": 55.0, "mem": 22.0}],
                            },
                            {
                                "timestamp": inc_ts,
                                "formatted_time": "2026-09-20 12:08:24",
                                "cpu_percent": 98.2,
                                "memory_percent": 94.0,
                                "processes": [{"pid": 4812, "name": "worker.exe", "cpu": 92.0, "mem": 40.0}],
                            },
                        ],
                    }
                ),
                json.dumps(
                    [
                        {"offset": -60, "category": "RESOURCE", "event": "Memory spike", "severity": "WARN"},
                        {"timestamp": "2026-09-20 12:08:24", "offset": 0, "category": "SYS.FAILURE", "event": "Crash", "severity": "CRITICAL"},
                    ]
                ),
                json.dumps({}),
            ),
        )
        conn.commit()
        conn.close()

        # Fetch legacy '#' incident via URL-encoded path
        inc_res = self.client.get("/api/incidents/%232645")
        self.assertEqual(inc_res.status_code, 200)
        inc = inc_res.get_json()["incident"]
        self.assertTrue(inc["is_simulated"])
        self.assertEqual(inc["verification_status"], "SIMULATED")
        self.assertRegex(inc["formatted_time"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")

        # Reconstruct legacy incident -> normalized offsets, HH:MM:SS timestamps, valid map
        rec_res = self.client.get("/api/reconstruct/%232645")
        self.assertEqual(rec_res.status_code, 200)
        rec = rec_res.get_json()
        self.assertEqual(len(rec["telemetry_series"]), 2)
        self.assertEqual(rec["telemetry_series"][0]["offset_seconds"], -60)
        self.assertEqual(rec["telemetry_series"][1]["offset_seconds"], 0)
        for sample in rec["telemetry_series"]:
            self.assertRegex(sample["formatted_time"], r"^\d{2}:\d{2}:\d{2}$")
        for ev in rec["timeline"]:
            self.assertRegex(ev["timestamp"], r"^\d{2}:\d{2}:\d{2}$")
        self.assertIn("disclaimer", rec["relationship_map"])
        self.assertIsInstance(rec["relationship_map"]["nodes"], list)

        # Generate forensic report for legacy '#' incident & confirm archive listing
        rpt_res = self.client.get("/api/report/%232645")
        self.assertEqual(rpt_res.status_code, 200)
        rpt = rpt_res.get_json()
        self.assertEqual(rpt["incident_id"], "#2645")
        self.assertRegex(rpt["failure_time"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertRegex(rpt["generated_at"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.assertEqual(rpt["telemetry_stats"]["samples_recorded"], 2)

        archive_res = self.client.get("/api/reports")
        self.assertEqual(archive_res.status_code, 200)
        self.assertEqual(len(archive_res.get_json()["reports"]), 1)

    def test_distinguish_resource_anomaly_process_termination_and_confirmed_failure(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            cpu_warn_threshold=85.0,
            cpu_critical_threshold=95.0,
            sustained_warn_seconds=3.0,
            sustained_critical_seconds=4.0,
            watched_processes=["db_worker.exe"],
            dedup_cooldown_seconds=300.0,
        )
        buf = RollingTelemetryBuffer(300, "bb-classify-01", db_path=self.db_path)
        sync = OfflineSyncBuffer("bb-classify-01", db_path=self.db_path)
        detector = AnomalyDetector("bb-classify-01", cfg, buf, sync, db_path=self.db_path)

        t0 = 1700010000.0
        # 1. Sustained critical CPU saturation -> SUSPECTED resource anomaly (never CONFIRMED)
        res_incidents = []
        for dt in range(0, 7):
            s = {
                "timestamp": t0 + dt,
                "cpu_percent": 98.0,
                "memory_percent": 50.0,
                "disk_percent": 40.0,
                "net_sent": 100,
                "net_recv": 100,
                "processes": [{"pid": 10, "name": "db_worker.exe", "status": "running", "cpu": 90.0, "mem": 10.0}],
                "watched_processes": {"db_worker.exe": [10]},
            }
            buf.append(s, persist=True)
            res_incidents.extend(detector.evaluate_sample(s))

        self.assertTrue(len(res_incidents) >= 1)
        for inc in res_incidents:
            self.assertEqual(inc["verification_status"], VERIFICATION_SUSPECTED)
            self.assertEqual(inc["classification"], "RESOURCE_ANOMALY")
            self.assertNotEqual(inc["verification_status"], VERIFICATION_CONFIRMED)

        # 2. Watched process exits -> OBSERVED termination (not CONFIRMED unexpected crash)
        s_exit = {
            "timestamp": t0 + 10,
            "cpu_percent": 15.0,
            "memory_percent": 40.0,
            "disk_percent": 40.0,
            "net_sent": 50,
            "net_recv": 50,
            "processes": [],
            "watched_processes": {"db_worker.exe": []},
        }
        buf.append(s_exit, persist=True)
        proc_incidents = detector.evaluate_sample(s_exit)
        self.assertEqual(len(proc_incidents), 1)
        self.assertEqual(proc_incidents[0]["verification_status"], VERIFICATION_OBSERVED)
        self.assertEqual(proc_incidents[0]["classification"], "OBSERVED_PROCESS_TERMINATION")

        # 3. Ungraceful OS reboot -> CONFIRMED unexpected failure
        reboot_incidents = detector.check_startup_anomalies(
            previous_state={
                "boot_time": t0 - 1000,
                "last_heartbeat": t0 + 10,
                "clean_shutdown": False,
            },
            current_boot_time=t0 + 500,
            now_ts=t0 + 520,
        )
        self.assertEqual(len(reboot_incidents), 1)
        self.assertEqual(reboot_incidents[0]["verification_status"], VERIFICATION_CONFIRMED)
        self.assertEqual(reboot_incidents[0]["classification"], "CONFIRMED_UNEXPECTED_FAILURE")

        # Verify API filtering across all three real classifications
        self.assertEqual(len(self.client.get("/api/incidents?verification=CONFIRMED").get_json()["incidents"]), 1)
        self.assertEqual(len(self.client.get("/api/incidents?verification=OBSERVED").get_json()["incidents"]), 1)
        self.assertGreaterEqual(len(self.client.get("/api/incidents?verification=SUSPECTED").get_json()["incidents"]), 1)

    def test_simulated_incidents_blocked_from_real_telemetry_and_sync_queue(self):
        # Run two simulations
        r1 = self.client.post("/api/simulate")
        r2 = self.client.post("/api/simulate")
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r2.status_code, 200)
        sim_inc = r1.get_json()["incident"]

        # Zero rows in real metrics_history and zero rows in sync_queue
        self.assertEqual(len(database.get_recent_metrics(limit=100, db_path=self.db_path)), 0)
        self.assertEqual(database.get_sync_queue_stats(db_path=self.db_path)["total"], 0)

        # Even direct DB-level enqueue_sync_item rejects simulated payloads
        blocked = database.enqueue_sync_item(
            device_id="bb-test",
            payload_type="INCIDENT",
            idempotency_key="sim-direct-guard",
            payload={"data": sim_inc},
            db_path=self.db_path,
        )
        self.assertFalse(blocked)
        self.assertEqual(database.get_sync_queue_stats(db_path=self.db_path)["total"], 0)

        # Verify full reconstruction payload for simulated incident (telemetry, timeline, processes, map)
        rec = self.client.get(f"/api/reconstruct/{sim_inc['id']}").get_json()
        self.assertEqual(len(rec["telemetry_series"]), 61)
        self.assertGreater(len(rec["telemetry_series"][0]["processes"]), 0)
        self.assertGreater(len(rec["timeline"]), 0)
        self.assertEqual(len(rec["relationship_map"]["nodes"]), 5)
        self.assertEqual(len(rec["relationship_map"]["links"]), 4)


if __name__ == "__main__":
    unittest.main()
