"""
Phase 3 Automated Tests — Telemetry Cadence, Clock-Aligned Aggregation, Instance Lock,
Cached Process Scanning, and Offline Queue Shedding (REAL local SQLite & psutil).
"""

import os
import tempfile
import time
import unittest

import database
from agent.aggregator import MinuteAggregator
from agent.collector import ALLOWED_PROCESS_FIELDS, SystemTelemetryCollector
from agent.config import AgentConfig
from agent.instance_lock import AgentInstanceLock
from agent.runner import BlackBoxAgent


class _ClockCollector:
    def __init__(self, boot_time=1700000000.0):
        self.boot_time = boot_time

    def get_boot_time(self):
        return self.boot_time

    def collect(self, timestamp=None):
        ts = float(timestamp) if timestamp is not None else time.time()
        return {
            "timestamp": ts,
            "formatted_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
            "cpu_percent": 32.0,
            "memory_percent": 58.0,
            "disk_percent": 44.0,
            "net_sent": 100,
            "net_recv": 250,
            "processes": [{"pid": 1, "name": "init", "status": "running", "cpu": 0.5, "mem": 0.2}],
            "watched_processes": {},
            "boot_time": self.boot_time,
        }


class TestPhase3AggregationAndCadence(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "phase3_agg.db")
        self.identity_file = os.path.join(self.tmpdir.name, "device_identity.json")
        self.cred_file = os.path.join(self.tmpdir.name, "device_credentials.json")
        database.init_db(db_path=self.db_path)

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_minute_aggregator_clock_aligned_non_overlapping_and_deduplicates(self):
        agg = MinuteAggregator(bucket_seconds=60)
        base = 1796900400.0  # Exact minute boundary (divisible by 60)

        # Minute 0: 10 samples + 1 duplicate timestamp -> must count as 10
        for i in range(10):
            self.assertTrue(
                agg.add(
                    {
                        "timestamp": base + i * 5,
                        "cpu_percent": 20.0 + i,
                        "memory_percent": 50.0,
                        "disk_percent": 40.0,
                        "net_sent": 100,
                        "net_recv": 200,
                    }
                )
            )
        # Duplicate timestamp ignored
        self.assertFalse(
            agg.add(
                {
                    "timestamp": base + 5,
                    "cpu_percent": 99.0,
                    "memory_percent": 99.0,
                    "disk_percent": 99.0,
                    "net_sent": 999,
                    "net_recv": 999,
                }
            )
        )

        # Minute 0 is still open at base + 59 -> must NOT emit partial batch
        self.assertEqual(agg.closed_summaries(base + 59), [])

        # Minute 1 starts at base + 60 -> Minute 0 closes cleanly with exact non-overlapping window
        agg.add(
            {
                "timestamp": base + 65,
                "cpu_percent": 40.0,
                "memory_percent": 55.0,
                "disk_percent": 41.0,
                "net_sent": 500,
                "net_recv": 600,
            }
        )
        closed = agg.closed_summaries(base + 65)
        self.assertEqual(len(closed), 1)
        m0 = closed[0]
        self.assertEqual(m0["window_start"], base)
        self.assertEqual(m0["window_end"], base + 60.0)
        self.assertEqual(m0["sample_count"], 10)
        self.assertAlmostEqual(m0["cpu_avg"], 24.5, places=1)
        self.assertAlmostEqual(m0["cpu_max"], 29.0, places=1)
        self.assertEqual(m0["net_sent_bytes"], 1000)
        self.assertEqual(m0["net_recv_bytes"], 2000)

        agg.mark_flushed(m0["window_start"])
        self.assertEqual(agg.closed_summaries(base + 65), [])
        # Re-adding an already flushed bucket is rejected
        self.assertFalse(
            agg.add({"timestamp": base + 12, "cpu_percent": 10.0, "memory_percent": 10.0, "disk_percent": 10.0})
        )

    def test_restart_rehydrates_unflushed_samples_without_discarding_offline_data(self):
        base = 1796901000.0  # Exact minute boundary
        cfg = AgentConfig(
            db_path=self.db_path,
            identity_file=self.identity_file,
            credential_file=self.cred_file,
            sync_batch_interval_seconds=60.0,
            cloud_sync_enabled=False,
        )

        # Agent session 1 collects 5 samples inside minute [base, base+60) then stops before minute ends
        a1 = BlackBoxAgent(config=cfg, collector=_ClockCollector())
        a1.initialize(now_ts=base + 1)
        for sec in (5, 15, 25, 35, 45):
            a1.step(timestamp=base + sec)
        a1.shutdown(clean=True, timestamp=base + 46)

        # No partial TELEMETRY_BATCH should have been emitted yet
        batches_before = [
            item
            for item in database.get_pending_sync_items(limit=50, db_path=self.db_path)
            if item["payload_type"] == "TELEMETRY_BATCH"
        ]
        self.assertEqual(len(batches_before), 0)

        # Agent session 2 starts after the minute closes -> rehydrates the 5 persisted samples and queues bucket!
        a2 = BlackBoxAgent(config=cfg, collector=_ClockCollector())
        a2.initialize(now_ts=base + 70)
        a2.shutdown(clean=True, timestamp=base + 71)

        batches_after = [
            item
            for item in database.get_pending_sync_items(limit=50, db_path=self.db_path)
            if item["payload_type"] == "TELEMETRY_BATCH"
        ]
        self.assertEqual(len(batches_after), 1)
        data = batches_after[0]["payload"]["data"]
        self.assertEqual(data["window_start"], base)
        self.assertEqual(data["window_end"], base + 60.0)
        self.assertEqual(data["sample_count"], 5)
        self.assertEqual(data["net_sent_bytes"], 500)

    def test_agent_instance_lock_prevents_concurrent_duplicate_agents(self):
        lock_path = os.path.join(self.tmpdir.name, "vault.agent.lock")
        lock1 = AgentInstanceLock(lock_path)
        lock2 = AgentInstanceLock(lock_path)

        self.assertTrue(lock1.acquire())
        self.assertTrue(lock1.held)
        self.assertFalse(lock2.acquire())
        self.assertFalse(lock2.held)

        lock1.release()
        self.assertFalse(lock1.held)
        self.assertTrue(lock2.acquire())
        lock2.release()

    def test_collector_caches_process_scan_and_preserves_privacy_allowlist(self):
        collector = SystemTelemetryCollector(
            top_process_limit=5, process_scan_interval=60.0
        )
        s1 = collector.collect()
        s2 = collector.collect()
        s3 = collector.collect()

        # Process scan ran only once across 3 rapid calls (eliminating 5s/tick Windows stall)
        self.assertEqual(collector.scan_count, 1)
        self.assertEqual(len(s1["processes"]), len(s2["processes"]))
        self.assertEqual(len(s2["processes"]), len(s3["processes"]))
        for proc in s1["processes"]:
            self.assertTrue(set(proc.keys()).issubset(ALLOWED_PROCESS_FIELDS))

    def test_sync_queue_bounds_combined_pending_and_failed_prioritizing_incidents(self):
        # Insert 1 INCIDENT, 2 TELEMETRY_BATCH, and 2 EVENT rows and mark them FAILED (outage backlog)
        now = time.time()
        database.enqueue_sync_item("bb-1", "EVENT", "ev-000001", {"x": 1}, max_queue_items=10, timestamp=now, db_path=self.db_path)
        database.enqueue_sync_item("bb-1", "EVENT", "ev-000002", {"x": 2}, max_queue_items=10, timestamp=now + 1, db_path=self.db_path)
        database.enqueue_sync_item("bb-1", "TELEMETRY_BATCH", "tb-000001", {"x": 3}, max_queue_items=10, timestamp=now + 2, db_path=self.db_path)
        database.enqueue_sync_item("bb-1", "INCIDENT", "inc-000001", {"x": 4}, max_queue_items=10, timestamp=now + 3, db_path=self.db_path)

        ids = [r["id"] for r in database.get_pending_sync_items(limit=10, db_path=self.db_path)]
        database.schedule_sync_retry(ids, backoff_seconds=60, error_message="offline", now_ts=now + 4, db_path=self.db_path)

        # Now enqueue a new batch with max_queue_items=3 -> oldest EVENTs must be shed first; INCIDENT preserved!
        database.enqueue_sync_item("bb-1", "TELEMETRY_BATCH", "tb-000002", {"x": 5}, max_queue_items=3, timestamp=now + 5, db_path=self.db_path)

        stats = database.get_sync_queue_stats(db_path=self.db_path)
        self.assertEqual(stats["pending"] + stats["failed"], 3)

        remaining = database.get_sync_batch_ready(limit=10, now_ts=now + 120, db_path=self.db_path)
        rem_keys = {r["idempotency_key"] for r in remaining}
        self.assertIn("inc-000001", rem_keys)
        self.assertNotIn("ev-000001", rem_keys)
        self.assertNotIn("ev-000002", rem_keys)


if __name__ == "__main__":
    unittest.main()
