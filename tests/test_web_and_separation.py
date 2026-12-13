import os
import sqlite3
import tempfile
import time
import unittest

import app as app_module
import database
from agent.config import AgentConfig
from agent.runner import BlackBoxAgent
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient


class TestWebAppAndDataSeparation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_web.db")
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

    def test_flask_security_defaults_and_agent_decoupling(self):
        # Debug must be disabled by default and bind to localhost
        old_debug = os.environ.pop("FLASK_DEBUG", None)
        old_host = os.environ.pop("FLASK_HOST", None)
        try:
            cfg = app_module.get_server_config()
            self.assertFalse(cfg["debug"])
            self.assertEqual(cfg["host"], "127.0.0.1")
            self.assertFalse(self.flask_app.config["DEBUG"])
        finally:
            if old_debug is not None:
                os.environ["FLASK_DEBUG"] = old_debug
            if old_host is not None:
                os.environ["FLASK_HOST"] = old_host

        # Flask startup must NOT auto-start a monitoring agent
        res = self.client.get("/api/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "AWAITING_AGENT")
        self.assertFalse(data["recording_active"])
        self.assertEqual(data["buffer_samples"], 0)

    def test_simulation_strictly_separated_from_real_telemetry_and_incidents(self):
        # Capture 1 real sample via standalone agent
        cfg = AgentConfig(db_path=self.db_path, identity_file=self.identity_file)
        agent = BlackBoxAgent(config=cfg)
        agent.run_once()

        before_metrics = database.get_recent_metrics(limit=100, db_path=self.db_path)
        before_sync = database.get_sync_queue_stats(db_path=self.db_path)["pending"]

        # Trigger simulated incident via API
        sim_res = self.client.post("/api/simulate")
        self.assertEqual(sim_res.status_code, 200)
        sim_payload = sim_res.get_json()
        self.assertTrue(sim_payload["simulation_mode"])
        sim_inc = sim_payload["incident"]
        self.assertTrue(sim_inc["is_simulated"])
        self.assertEqual(sim_inc["verification_status"], "SIMULATED")
        self.assertEqual(sim_inc["origin"], "SIMULATED")

        # Real metrics_history must remain completely untouched by simulation!
        after_metrics = database.get_recent_metrics(limit=100, db_path=self.db_path)
        self.assertEqual(len(after_metrics), len(before_metrics))

        # Offline sync queue must NOT receive simulated incidents!
        after_sync = database.get_sync_queue_stats(db_path=self.db_path)["pending"]
        self.assertEqual(after_sync, before_sync)

        # Filtering REAL vs SIMULATED incidents
        real_incs = self.client.get("/api/incidents?origin=REAL").get_json()["incidents"]
        sim_incs = self.client.get("/api/incidents?origin=SIMULATED").get_json()["incidents"]
        self.assertEqual(len(real_incs), 0)
        self.assertEqual(len(sim_incs), 1)

        # Filtering REAL vs SIMULATED event stream
        real_events = self.client.get("/api/stream?origin=REAL").get_json()["events"]
        sim_events = self.client.get("/api/stream?origin=SIMULATED").get_json()["events"]
        self.assertTrue(all(not e["is_simulated"] for e in real_events))
        self.assertTrue(len(sim_events) > 0 and all(e["is_simulated"] for e in sim_events))

    def test_reconstruction_and_forensic_report_for_real_and_simulated_incidents(self):
        # Record a real confirmed incident directly after real telemetry
        now = time.time()
        database.upsert_device(
            {
                "device_id": "bb-real-device-01",
                "hostname_hash": "abcdef1234567890",
                "os_family": "Linux",
                "os_release": "6.0",
                "architecture": "x86_64",
                "cpu_count": 4,
                "first_seen": now - 60,
            },
            db_path=self.db_path,
        )
        database.record_metric(
            96.0, 88.0, 50.0, 1024, 2048,
            [{"pid": 77, "name": "api_worker", "status": "running", "cpu": 92.0, "mem": 40.0}],
            timestamp=now - 5,
            device_id="bb-real-device-01",
            db_path=self.db_path,
        )
        real_inc = {
            "id": "INC-20261210-100000-ABCD",
            "timestamp": now,
            "formatted_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
            "title": "CONFIRMED CRITICAL CPU SATURATION (96.0%)",
            "severity": "CRITICAL",
            "category": "RESOURCE",
            "summary": "Sustained critical CPU load observed.",
            "metrics_snapshot": {
                "cpu_peak": 96.0,
                "memory_peak": 88.0,
                "disk_peak": 50.0,
                "duration_seconds": 5,
                "history": [],
            },
            "timeline": [
                {"timestamp": "10:00:00", "offset": 0, "category": "RESOURCE", "event": "Critical CPU sustained", "severity": "CRITICAL"}
            ],
            "relationship_map": {
                "title": "OBSERVED EVENT RELATIONSHIP GRAPH",
                "disclaimer": "Events observed near failure window. Does not establish definitive root cause.",
                "nodes": [{"id": "n_end", "label": "CRITICAL CPU", "category": "RESOURCE", "severity": "CRITICAL"}],
                "links": [],
            },
            "device_id": "bb-real-device-01",
            "is_simulated": False,
            "verification_status": "CONFIRMED",
            "incident_type": "SUSTAINED_CPU_CRITICAL",
            "fingerprint": "bb-real-device-01:SUSTAINED_CPU_CRITICAL",
        }
        database.save_incident(real_inc, db_path=self.db_path)

        # Reconstruct real incident (should hydrate from metrics_history fallback)
        rec_res = self.client.get(f"/api/reconstruct/{real_inc['id']}")
        self.assertEqual(rec_res.status_code, 200)
        rec = rec_res.get_json()
        self.assertEqual(len(rec["telemetry_series"]), 1)
        self.assertEqual(rec["incident"]["verification_status"], "CONFIRMED")
        self.assertFalse(rec["incident"]["is_simulated"])

        # Generate forensic report for real incident
        rpt_res = self.client.get(f"/api/report/{real_inc['id']}")
        self.assertEqual(rpt_res.status_code, 200)
        rpt = rpt_res.get_json()
        self.assertEqual(rpt["black_box_id"], "bb-real-device-01")
        self.assertEqual(rpt["origin"], "REAL")
        self.assertEqual(rpt["verification_status"], "CONFIRMED")
        self.assertEqual(rpt["telemetry_stats"]["samples_recorded"], 1)

        # Check UI page, device endpoint, and sync-queue endpoint
        self.assertEqual(self.client.get("/").status_code, 200)
        dev_res = self.client.get("/api/device")
        self.assertEqual(dev_res.status_code, 200)
        self.assertEqual(dev_res.get_json()["device"]["device_id"], "bb-real-device-01")

        sq_res = self.client.get("/api/sync-queue?preview=1")
        self.assertEqual(sq_res.status_code, 200)
        self.assertFalse(sq_res.get_json()["cloud_sync_enabled"])

    def test_legacy_database_migration(self):
        legacy_db = os.path.join(self.tmpdir.name, "legacy.db")
        conn = sqlite3.connect(legacy_db)
        cur = conn.cursor()
        cur.execute(
            """
            CREATE TABLE metrics_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                formatted_time TEXT NOT NULL,
                cpu_percent REAL NOT NULL,
                memory_percent REAL NOT NULL,
                disk_percent REAL NOT NULL,
                net_sent INTEGER NOT NULL,
                net_recv INTEGER NOT NULL,
                active_processes_json TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE events_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                formatted_time TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                source TEXT NOT NULL,
                message TEXT NOT NULL,
                details_json TEXT
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE incidents (
                id TEXT PRIMARY KEY,
                timestamp REAL NOT NULL,
                formatted_time TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                summary TEXT NOT NULL,
                metrics_snapshot_json TEXT NOT NULL,
                timeline_json TEXT NOT NULL,
                relationship_map_json TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE forensic_reports (
                report_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL,
                generated_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            INSERT INTO incidents VALUES (
                '#1234', 1700000000.0, '2026-01-01 00:00:00',
                'SIMULATED APPLICATION FAILURE (#0042 RECONSTRUCTION)',
                'CRITICAL', 'SYS.FAILURE', 'Legacy sim', '{}', '[]', '{}'
            )
            """
        )
        cur.execute(
            """
            INSERT INTO events_log (timestamp, formatted_time, severity, category, source, message, details_json)
            VALUES (1700000000.0, '00:00:00.000', 'WARN', 'RESOURCE', 'SIMULATION', '[SIMULATION] Memory Leak', '{}')
            """
        )
        conn.commit()
        conn.close()

        # Run migration
        database.init_db(db_path=legacy_db)
        inc = database.get_incident_by_id("#1234", db_path=legacy_db)
        self.assertIsNotNone(inc)
        self.assertTrue(inc["is_simulated"])
        self.assertEqual(inc["verification_status"], "SIMULATED")

        events = database.get_events_stream(limit=10, origin_filter="SIMULATED", db_path=legacy_db)
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0]["is_simulated"])


if __name__ == "__main__":
    unittest.main()
