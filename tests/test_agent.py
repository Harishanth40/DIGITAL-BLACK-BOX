import json
import os
import tempfile
import time
import unittest

import database
from agent.buffer import RollingTelemetryBuffer
from agent.collector import ALLOWED_PROCESS_FIELDS, SystemTelemetryCollector
from agent.config import AgentConfig
from agent.detector import (
    VERIFICATION_CONFIRMED,
    VERIFICATION_OBSERVED,
    VERIFICATION_SUSPECTED,
    AnomalyDetector,
)
from agent.identity import DeviceIdentityManager
from agent.runner import BlackBoxAgent
from agent.sync_buffer import OfflineSyncBuffer


class FakeCollector:
    """Deterministic telemetry collector for repeatable anomaly/restart tests."""

    def __init__(self, samples, boot_time=1700000000.0):
        self._samples = list(samples)
        self._idx = 0
        self.boot_time = boot_time

    def get_boot_time(self):
        return self.boot_time

    def collect(self, timestamp=None):
        sample = dict(self._samples[min(self._idx, len(self._samples) - 1)])
        self._idx += 1
        ts = float(timestamp) if timestamp is not None else float(sample["timestamp"])
        sample["timestamp"] = ts
        sample.setdefault("formatted_time", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)))
        sample.setdefault("boot_time", self.boot_time)
        sample.setdefault("disk_percent", 45.0)
        sample.setdefault("net_sent", 512)
        sample.setdefault("net_recv", 1024)
        sample.setdefault("processes", [{"pid": 100, "name": "python.exe", "status": "running", "cpu": 2.0, "mem": 1.5}])
        sample.setdefault("watched_processes", {})
        return sample


class TestStandaloneAgent(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_blackbox.db")
        self.identity_file = os.path.join(self.tmpdir.name, "device_identity.json")
        database.init_db(db_path=self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_device_identity_persistence_and_privacy(self):
        mgr = DeviceIdentityManager(self.identity_file, db_path=self.db_path)
        first = mgr.load_or_create()
        second = mgr.load_or_create()

        self.assertEqual(first["device_id"], second["device_id"])
        self.assertTrue(first["device_id"].startswith("bb-"))
        self.assertEqual(len(first["hostname_hash"]), 16)
        self.assertNotIn("username", first)
        self.assertNotIn("password", first)
        self.assertNotIn("ip_address", first)

        db_device = database.get_primary_device(db_path=self.db_path)
        self.assertIsNotNone(db_device)
        self.assertEqual(db_device["device_id"], first["device_id"])

    def test_collector_real_psutil_and_privacy_guarantees(self):
        collector = SystemTelemetryCollector(top_process_limit=5)
        sample = collector.collect()

        self.assertGreaterEqual(sample["cpu_percent"], 0.0)
        self.assertGreaterEqual(sample["memory_percent"], 0.0)
        self.assertGreaterEqual(sample["disk_percent"], 0.0)
        self.assertGreaterEqual(sample["net_sent"], 0)
        self.assertGreaterEqual(sample["net_recv"], 0)
        self.assertGreater(sample["boot_time"], 0)

        for proc in sample["processes"]:
            self.assertTrue(set(proc.keys()).issubset(ALLOWED_PROCESS_FIELDS))
            for forbidden in ("cmdline", "environ", "username", "password", "open_files"):
                self.assertNotIn(forbidden, proc)

    def test_rolling_five_minute_buffer_persistence_and_trimming(self):
        buf = RollingTelemetryBuffer(
            window_seconds=300, device_id="bb-test-01", db_path=self.db_path
        )
        t0 = 1700000000.0
        # Insert 360 seconds of samples at 10-second intervals (37 samples)
        for offset in range(0, 361, 10):
            buf.append(
                {
                    "timestamp": t0 + offset,
                    "cpu_percent": 20.0 + (offset / 10.0),
                    "memory_percent": 50.0,
                    "disk_percent": 40.0,
                    "net_sent": 100,
                    "net_recv": 200,
                    "processes": [],
                },
                persist=True,
            )

        # Only samples in [t0+60, t0+360] should remain (31 samples)
        self.assertEqual(len(buf), 31)
        persisted = database.get_recent_metrics(limit=100, db_path=self.db_path)
        self.assertEqual(len(persisted), 31)
        self.assertGreaterEqual(persisted[0]["timestamp"], t0 + 60)

        # Reload into fresh buffer to confirm persistence
        buf2 = RollingTelemetryBuffer(
            window_seconds=300, device_id="bb-test-01", db_path=self.db_path
        )
        loaded = buf2.load_from_persistence()
        self.assertEqual(len(loaded), 31)

        snap = buf2.snapshot_for_incident(incident_ts=t0 + 360)
        self.assertEqual(snap["sample_count"], 31)
        self.assertEqual(snap["history"][0]["offset_seconds"], -300)
        self.assertEqual(snap["history"][-1]["offset_seconds"], 0)
        self.assertAlmostEqual(snap["cpu_peak"], 56.0, places=1)

    def test_sustained_resource_anomaly_suspected_vs_confirmed_and_dedup(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            sampling_interval=1.0,
            cpu_warn_threshold=85.0,
            cpu_critical_threshold=95.0,
            sustained_warn_seconds=5.0,
            sustained_critical_seconds=8.0,
            dedup_cooldown_seconds=300.0,
        )
        buf = RollingTelemetryBuffer(300, "bb-test-02", db_path=self.db_path)
        sync = OfflineSyncBuffer("bb-test-02", db_path=self.db_path)
        detector = AnomalyDetector("bb-test-02", cfg, buf, sync, db_path=self.db_path)

        t0 = 1700001000.0

        # 1. Transient spike (3 seconds) -> should NOT generate an incident
        for dt, cpu in [(0, 90.0), (1, 91.0), (2, 89.0), (3, 30.0)]:
            sample = {
                "timestamp": t0 + dt,
                "cpu_percent": cpu,
                "memory_percent": 40.0,
                "disk_percent": 40.0,
                "net_sent": 100,
                "net_recv": 100,
                "processes": [],
            }
            buf.append(sample, persist=True)
            self.assertEqual(detector.evaluate_sample(sample), [])

        # 2. Sustained warn (88% for 6 seconds) -> SUSPECTED incident, no duplicate
        suspected_incidents = []
        for dt in range(10, 20):
            sample = {
                "timestamp": t0 + dt,
                "cpu_percent": 88.0,
                "memory_percent": 45.0,
                "disk_percent": 40.0,
                "net_sent": 100,
                "net_recv": 100,
                "processes": [{"pid": 99, "name": "compute.exe", "status": "running", "cpu": 80.0, "mem": 12.0}],
            }
            buf.append(sample, persist=True)
            suspected_incidents.extend(detector.evaluate_sample(sample))

        self.assertEqual(len(suspected_incidents), 1)
        self.assertEqual(suspected_incidents[0]["verification_status"], VERIFICATION_SUSPECTED)
        self.assertFalse(suspected_incidents[0]["is_simulated"])
        self.assertGreater(suspected_incidents[0]["metrics_snapshot"]["sample_count"], 5)

        # 3. Escalate to critical saturation (97.5% for 10 seconds) -> still SUSPECTED resource anomaly, NOT confirmed app crash
        saturation_incidents = []
        for dt in range(20, 32):
            sample = {
                "timestamp": t0 + dt,
                "cpu_percent": 97.5,
                "memory_percent": 45.0,
                "disk_percent": 40.0,
                "net_sent": 100,
                "net_recv": 100,
                "processes": [{"pid": 99, "name": "compute.exe", "status": "running", "cpu": 95.0, "mem": 12.0}],
            }
            buf.append(sample, persist=True)
            saturation_incidents.extend(detector.evaluate_sample(sample))

        self.assertEqual(len(saturation_incidents), 1)
        self.assertEqual(saturation_incidents[0]["verification_status"], VERIFICATION_SUSPECTED)
        self.assertEqual(saturation_incidents[0]["classification"], "RESOURCE_ANOMALY")
        self.assertEqual(saturation_incidents[0]["severity"], "CRITICAL")
        self.assertEqual(saturation_incidents[0]["category"], "RESOURCE")
        self.assertNotIn("CONFIRMED", saturation_incidents[0]["title"])

    def test_monitored_process_termination_and_deduplication(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            watched_processes=["worker.exe"],
            dedup_cooldown_seconds=300.0,
        )
        buf = RollingTelemetryBuffer(300, "bb-test-03", db_path=self.db_path)
        sync = OfflineSyncBuffer("bb-test-03", db_path=self.db_path)
        detector = AnomalyDetector("bb-test-03", cfg, buf, sync, db_path=self.db_path)

        t0 = 1700002000.0
        s1 = {
            "timestamp": t0,
            "cpu_percent": 25.0,
            "memory_percent": 50.0,
            "disk_percent": 40.0,
            "net_sent": 10,
            "net_recv": 20,
            "processes": [{"pid": 4321, "name": "worker.exe", "status": "running", "cpu": 5.0, "mem": 4.0}],
            "watched_processes": {"worker.exe": [4321]},
        }
        buf.append(s1, persist=True)
        self.assertEqual(detector.evaluate_sample(s1), [])

        # Watched process vanishes -> OBSERVED process termination (distinct from CONFIRMED unexpected crash)
        s2 = dict(s1, timestamp=t0 + 2, processes=[], watched_processes={"worker.exe": []})
        buf.append(s2, persist=True)
        created = detector.evaluate_sample(s2)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["verification_status"], VERIFICATION_OBSERVED)
        self.assertEqual(created[0]["classification"], "OBSERVED_PROCESS_TERMINATION")
        self.assertEqual(created[0]["incident_type"], "PROCESS_TERMINATED")
        self.assertNotEqual(created[0]["verification_status"], VERIFICATION_CONFIRMED)

        # Respawn and die again inside cooldown -> deduplicated!
        s3 = dict(s1, timestamp=t0 + 10, watched_processes={"worker.exe": [5000]})
        buf.append(s3, persist=True)
        detector.evaluate_sample(s3)
        s4 = dict(s1, timestamp=t0 + 12, watched_processes={"worker.exe": []})
        buf.append(s4, persist=True)
        self.assertEqual(detector.evaluate_sample(s4), [])

    def test_unexpected_restart_vs_clean_shutdown_and_interruption(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            unexpected_gap_seconds=20.0,
            dedup_cooldown_seconds=300.0,
        )
        t_boot_1 = 1700000000.0
        t_boot_2 = 1700005000.0

        # Run agent session 1 and leave it WITHOUT clean shutdown (simulating power loss/crash)
        samples_1 = [
            {"timestamp": t_boot_1 + 100, "cpu_percent": 75.0, "memory_percent": 82.0},
            {"timestamp": t_boot_1 + 105, "cpu_percent": 94.0, "memory_percent": 91.0},
        ]
        agent1 = BlackBoxAgent(
            config=cfg, collector=FakeCollector(samples_1, boot_time=t_boot_1)
        )
        agent1.initialize(now_ts=t_boot_1 + 99)
        agent1.step(timestamp=t_boot_1 + 100)
        agent1.step(timestamp=t_boot_1 + 105)
        # Deliberately omit agent1.shutdown(clean=True)

        # Agent session 2 boots after host reboot -> CONFIRMED UNEXPECTED_RESTART
        agent2 = BlackBoxAgent(
            config=cfg, collector=FakeCollector(samples_1, boot_time=t_boot_2)
        )
        startup_incidents = agent2.initialize(now_ts=t_boot_2 + 30)
        self.assertEqual(len(startup_incidents), 1)
        inc = startup_incidents[0]
        self.assertEqual(inc["incident_type"], "UNEXPECTED_RESTART")
        self.assertEqual(inc["verification_status"], VERIFICATION_CONFIRMED)
        # Verify pre-reboot telemetry was preserved in snapshot!
        self.assertEqual(inc["metrics_snapshot"]["sample_count"], 2)
        self.assertAlmostEqual(inc["metrics_snapshot"]["cpu_peak"], 94.0, places=1)

        # Clean shutdown followed by reboot -> NO unexpected restart incident
        agent2.shutdown(clean=True, timestamp=t_boot_2 + 40)
        agent3 = BlackBoxAgent(
            config=cfg, collector=FakeCollector(samples_1, boot_time=t_boot_2 + 1000)
        )
        clean_incidents = agent3.initialize(now_ts=t_boot_2 + 1030)
        self.assertEqual(clean_incidents, [])

        # Same boot_time, ungraceful exit, gap > unexpected_gap_seconds -> SUSPECTED AGENT_INTERRUPTION
        agent3.step(timestamp=t_boot_2 + 1035)
        # Omit clean shutdown
        agent4 = BlackBoxAgent(
            config=cfg, collector=FakeCollector(samples_1, boot_time=t_boot_2 + 1000)
        )
        gap_incidents = agent4.initialize(now_ts=t_boot_2 + 1100)
        self.assertEqual(len(gap_incidents), 1)
        self.assertEqual(gap_incidents[0]["incident_type"], "AGENT_INTERRUPTION")
        self.assertEqual(gap_incidents[0]["verification_status"], VERIFICATION_SUSPECTED)

    def test_offline_sync_buffer_privacy_idempotency_and_bounds(self):
        sync = OfflineSyncBuffer(
            device_id="bb-sync-01", max_queue_items=3, db_path=self.db_path
        )

        # Redaction + idempotency
        inserted_1 = sync.enqueue(
            payload_type="EVENT",
            unique_ref="ev-1",
            payload={
                "message": "Safe telemetry event",
                "password": "should-never-be-stored",
                "nested": {"cmdline": "secret --token=abc", "cpu": 42.0},
            },
            timestamp=1700000001.0,
        )
        inserted_dup = sync.enqueue(
            payload_type="EVENT",
            unique_ref="ev-1",
            payload={"message": "Duplicate"},
            timestamp=1700000002.0,
        )
        self.assertTrue(inserted_1)
        self.assertFalse(inserted_dup)

        # Simulated incidents must NOT be queued
        self.assertFalse(
            sync.enqueue_incident({"id": "SIM-1234", "is_simulated": True})
        )

        # Queue cap enforcement (max 3)
        for i in range(2, 6):
            sync.enqueue("EVENT", f"ev-{i}", {"index": i}, timestamp=1700000000.0 + i)

        pending = sync.peek_pending(limit=10)
        self.assertEqual(len(pending), 3)

        # Verify sensitive fields were stripped
        sync2 = OfflineSyncBuffer("bb-sync-02", max_queue_items=10, db_path=self.db_path)
        sync2.enqueue(
            "EVENT",
            "privacy-check",
            {"safe": "ok", "password": "pw", "environ": {"API_KEY": "123"}},
            timestamp=1700000100.0,
        )
        items = [p for p in sync2.peek_pending(20) if p["device_id"] == "bb-sync-02"]
        self.assertEqual(len(items), 1)
        raw_text = json.dumps(items[0]["payload"])
        self.assertNotIn("password", raw_text)
        self.assertNotIn("environ", raw_text)
        self.assertNotIn("API_KEY", raw_text)

    def test_agent_run_once_end_to_end(self):
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            sampling_interval=0.5,
        )
        agent = BlackBoxAgent(config=cfg)
        result = agent.run_once()

        self.assertIn("sample", result)
        state = database.get_agent_state(agent.device_id, db_path=self.db_path)
        self.assertIsNotNone(state)
        self.assertTrue(state["clean_shutdown"])
        self.assertEqual(state["status"], "STOPPED")
        self.assertGreaterEqual(
            len(database.get_recent_metrics(limit=10, db_path=self.db_path)), 1
        )
        self.assertGreaterEqual(
            database.get_sync_queue_stats(db_path=self.db_path)["pending"], 1
        )


if __name__ == "__main__":
    unittest.main()
