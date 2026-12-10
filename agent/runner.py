import argparse
import logging
import os
import signal
import sys
import threading
import time
from typing import Any, Dict, List, Optional

# Ensure project root is importable when invoked as `python agent/runner.py`
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import database
from agent.aggregator import MinuteAggregator
from agent.buffer import RollingTelemetryBuffer
from agent.collector import SystemTelemetryCollector
from agent.config import AgentConfig
from agent.credentials import DeviceCredentialStore
from agent.detector import AnomalyDetector
from agent.identity import DeviceIdentityManager
from agent.instance_lock import AgentAlreadyRunningError, AgentInstanceLock
from agent.sync_buffer import OfflineSyncBuffer
from agent.sync_worker import CloudSyncWorker
from cloud.config import CloudConfig
from cloud.supabase_client import SupabaseClient, SupabaseError

AGENT_VERSION = "2.1.1"

logger = logging.getLogger("digital_black_box.agent")


class BlackBoxAgent:
    """
    Standalone telemetry monitoring & forensic flight-recorder agent.
    Runs independently of the Flask web application and writes real host
    telemetry, anomaly events, incident snapshots, and clock-aligned offline
    sync batches to local SQLite storage.
    """

    def __init__(
        self,
        config: Optional[AgentConfig] = None,
        collector: Optional[SystemTelemetryCollector] = None,
        supabase_client: Optional[SupabaseClient] = None,
    ) -> None:
        self.config = config or AgentConfig.from_env()
        self.running = False
        self.started_at: float = 0.0
        self.identity: Dict[str, Any] = {}
        self.device_id: str = ""

        self.identity_manager = DeviceIdentityManager(
            identity_file=self.config.identity_file, db_path=self.config.db_path
        )
        self.credential_store = DeviceCredentialStore(self.config.credential_file)
        self.collector = collector or SystemTelemetryCollector(
            disk_path=self.config.disk_path,
            top_process_limit=self.config.top_process_limit,
            watched_processes=self.config.watched_processes,
            process_scan_interval=self.config.process_scan_interval,
        )
        self._supabase_client = supabase_client or SupabaseClient(
            CloudConfig(
                supabase_url=self.config.supabase_url,
                supabase_publishable_key=self.config.supabase_publishable_key,
                cloud_sync_enabled=self.config.cloud_sync_enabled,
                ingest_url_override=self.config.cloud_ingest_url,
                retention_days=self.config.cloud_retention_days,
            )
        )
        self.sync_worker = CloudSyncWorker(
            credential_store=self.credential_store,
            db_path=self.config.db_path,
            enabled=self.config.cloud_sync_enabled,
            batch_size=self.config.sync_batch_size,
            ingest_url_override=self.config.cloud_ingest_url,
            supabase_client=self._supabase_client,
        )
        self.aggregator = MinuteAggregator(
            bucket_seconds=int(self.config.sync_batch_interval_seconds)
        )
        self.instance_lock = AgentInstanceLock(f"{self.config.db_path}.agent.lock")

        self.buffer: Optional[RollingTelemetryBuffer] = None
        self.sync_buffer: Optional[OfflineSyncBuffer] = None
        self.detector: Optional[AnomalyDetector] = None

        self._last_sync_flush: float = 0.0
        self._last_cloud_poll: float = 0.0
        self._last_heartbeat_ts: float = 0.0
        self._sync_thread: Optional[threading.Thread] = None
        self._initialized: bool = False

    def initialize(self, now_ts: Optional[float] = None) -> List[Dict[str, Any]]:
        """
        Initialize SQLite schema, persistent device identity, startup restart detection,
        and rolling 5-minute buffer + aggregator hydration.
        """
        now = float(now_ts) if now_ts is not None else time.time()
        database.init_db(db_path=self.config.db_path)

        self.identity = self.identity_manager.load_or_create()
        self.device_id = self.identity["device_id"]
        self.started_at = now
        self._last_sync_flush = now
        self._last_heartbeat_ts = now

        self.buffer = RollingTelemetryBuffer(
            window_seconds=self.config.buffer_window_seconds,
            device_id=self.device_id,
            db_path=self.config.db_path,
        )
        self.sync_buffer = OfflineSyncBuffer(
            device_id=self.device_id,
            max_queue_items=self.config.max_sync_queue_items,
            db_path=self.config.db_path,
        )
        self.detector = AnomalyDetector(
            device_id=self.device_id,
            config=self.config,
            telemetry_buffer=self.buffer,
            sync_buffer=self.sync_buffer,
            db_path=self.config.db_path,
        )

        # Read prior state & load persisted pre-crash rolling buffer BEFORE pruning
        previous_state = database.get_agent_state(
            device_id=self.device_id, db_path=self.config.db_path
        )
        persisted_samples = self.buffer.load_from_persistence()

        # Rehydrate unflushed minute buckets from persisted rolling telemetry so offline
        # data spanning a restart is never discarded
        if persisted_samples:
            self.aggregator.add_many(persisted_samples)
            self.flush_closed_buckets(now_ts=now)

        current_boot_time = self.collector.get_boot_time()
        startup_incidents = self.detector.check_startup_anomalies(
            previous_state=previous_state,
            current_boot_time=current_boot_time,
            now_ts=now,
        )

        # Mark agent ONLINE with clean_shutdown=False while active
        database.upsert_agent_state(
            device_id=self.device_id,
            agent_version=AGENT_VERSION,
            boot_time=current_boot_time,
            started_at=self.started_at,
            last_heartbeat=now,
            sampling_interval=self.config.sampling_interval,
            buffer_window_seconds=self.config.buffer_window_seconds,
            clean_shutdown=False,
            status="ONLINE",
            watched_processes=self.config.watched_processes,
            db_path=self.config.db_path,
        )

        init_event = database.record_event(
            severity="INFO",
            category="SYS.INIT",
            source="AGENT",
            message=(
                f"Standalone Black Box Agent v{AGENT_VERSION} started "
                f"(device={self.device_id}, interval={self.config.sampling_interval}s, "
                f"buffer={self.config.buffer_window_seconds}s)."
            ),
            details=self.config.to_safe_dict(),
            timestamp=now,
            device_id=self.device_id,
            is_simulated=False,
            db_path=self.config.db_path,
        )
        self.sync_buffer.enqueue_event(init_event)
        self._initialized = True
        return startup_incidents

    def flush_closed_buckets(self, now_ts: Optional[float] = None) -> int:
        """
        Enqueue every closed clock-aligned telemetry bucket into SQLite `sync_queue`.
        Open buckets stay in memory (and in SQLite `metrics_history`) until their full
        window elapses so partial/overlapping batches are never emitted.
        """
        if self.sync_buffer is None:
            return 0
        now = float(now_ts) if now_ts is not None else time.time()
        flushed = 0
        for summary in self.aggregator.closed_summaries(now):
            self.sync_buffer.enqueue_aggregate(summary)
            self.aggregator.mark_flushed(summary["window_start"])
            flushed += 1
        if flushed:
            self._last_sync_flush = now
        return flushed

    def flush_sync_batch(self, timestamp: Optional[float] = None) -> bool:
        """Backwards-compatible alias flushing closed minute buckets."""
        return self.flush_closed_buckets(now_ts=timestamp) > 0

    def _trigger_async_sync(self, now_ts: float) -> None:
        """Run cloud sync on a single-flight daemon thread so network I/O never stalls 1 Hz sampling."""
        if self._sync_thread is not None and self._sync_thread.is_alive():
            return

        def _worker() -> None:
            try:
                self.sync_worker.sync_once(now_ts=now_ts)
            except Exception as exc:
                logger.warning("Background cloud sync error: %s", exc)

        self._sync_thread = threading.Thread(
            target=_worker, name="bb-cloud-sync", daemon=True
        )
        self._sync_thread.start()

    def step(
        self, timestamp: Optional[float] = None, async_sync: bool = False
    ) -> Dict[str, Any]:
        """Execute one telemetry collection, persistence, aggregation, detection, and heartbeat cycle."""
        if not self._initialized:
            self.initialize(now_ts=timestamp)

        assert self.buffer is not None
        assert self.detector is not None
        assert self.sync_buffer is not None

        sample = self.collector.collect(timestamp=timestamp)
        sample["device_id"] = self.device_id
        now = float(sample["timestamp"])

        persisted = self.buffer.append(sample, persist=True)
        incidents = self.detector.evaluate_sample(sample)

        # Feed clock-aligned minute aggregator and emit any newly closed minute buckets
        self.aggregator.add(persisted)
        self.flush_closed_buckets(now_ts=now)

        # Optionally drain offline sync_queue if cloud sync is explicitly enabled & paired
        sync_result: Optional[Dict[str, Any]] = None
        if (
            self.config.cloud_sync_enabled
            and (now - self._last_cloud_poll) >= self.config.sync_poll_interval_seconds
        ):
            self._last_cloud_poll = now
            if async_sync:
                self._trigger_async_sync(now_ts=now)
            else:
                sync_result = self.sync_worker.sync_once(now_ts=now)

        # Keep agent_state heartbeat fresh while minimizing extra SQLite commits at 1 Hz
        if (
            not async_sync
            or (now - self._last_heartbeat_ts) >= self.config.heartbeat_interval_seconds
            or incidents
        ):
            self._last_heartbeat_ts = now
            database.upsert_agent_state(
                device_id=self.device_id,
                agent_version=AGENT_VERSION,
                boot_time=float(sample.get("boot_time", 0.0)),
                started_at=self.started_at,
                last_heartbeat=now,
                sampling_interval=self.config.sampling_interval,
                buffer_window_seconds=self.config.buffer_window_seconds,
                clean_shutdown=False,
                status="ONLINE",
                watched_processes=self.config.watched_processes,
                last_metrics_timestamp=now,
                db_path=self.config.db_path,
            )

        return {"sample": persisted, "incidents": incidents, "cloud_sync": sync_result}

    def pair_with_code(
        self,
        pairing_code: str,
        label: Optional[str] = None,
        pair_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Exchange a short-lived single-use pairing code for a unique revocable device
        credential and save it securely to the local credential store.
        """
        database.init_db(db_path=self.config.db_path)
        identity = self.identity_manager.load_or_create()
        response = self._supabase_client.pair_device(
            pairing_code=pairing_code,
            identity=identity,
            label=label,
            pair_url=pair_url,
        )
        saved = self.credential_store.save(response)
        self.sync_worker.auth_revoked = False
        return {
            "cloud_device_uuid": saved["cloud_device_uuid"],
            "agent_device_id": saved["agent_device_id"],
            "credential_id": saved["credential_id"],
            "key_prefix": saved["key_prefix"],
            "ingest_url": saved["ingest_url"],
            "paired_at": saved["paired_at"],
        }

    def shutdown(self, clean: bool = True, timestamp: Optional[float] = None) -> None:
        if hasattr(self.collector, "stop_background_scanner"):
            try:
                self.collector.stop_background_scanner()
            except Exception:
                pass

        if self._sync_thread is not None and self._sync_thread.is_alive():
            self._sync_thread.join(timeout=3.0)

        if not self._initialized:
            self.instance_lock.release()
            return

        now = float(timestamp) if timestamp is not None else time.time()
        self.running = False
        self.flush_closed_buckets(now_ts=now)
        database.mark_agent_shutdown(
            device_id=self.device_id,
            clean=clean,
            timestamp=now,
            db_path=self.config.db_path,
        )
        if clean:
            ev = database.record_event(
                severity="INFO",
                category="SYS.INIT",
                source="AGENT",
                message="Standalone Black Box Agent stopped cleanly.",
                timestamp=now,
                device_id=self.device_id,
                is_simulated=False,
                db_path=self.config.db_path,
            )
            if self.sync_buffer is not None:
                self.sync_buffer.enqueue_event(ev)
        self.instance_lock.release()

    def run_once(self) -> Dict[str, Any]:
        startup_incidents = self.initialize()
        result = self.step()
        self.shutdown(clean=True)
        result["startup_incidents"] = startup_incidents
        return result

    def run_forever(self) -> None:
        if not self.instance_lock.acquire():
            raise AgentAlreadyRunningError(
                f"Another Digital Black Box agent is already monitoring vault '{self.config.db_path}'. "
                "Stop the existing agent process before starting a new one."
            )

        try:
            self.initialize()
            if hasattr(self.collector, "start_background_scanner"):
                self.collector.start_background_scanner()
            self.running = True
            logger.info(
                "Black Box Agent running | device_id=%s | interval=%.2fs | process_scan=%.1fs | db=%s",
                self.device_id,
                self.config.sampling_interval,
                self.config.process_scan_interval,
                self.config.db_path,
            )
            next_tick = time.monotonic()
            while self.running:
                try:
                    result = self.step(async_sync=True)
                    for inc in result["incidents"]:
                        logger.warning(
                            "Incident generated: %s [%s] %s",
                            inc["id"],
                            inc["verification_status"],
                            inc["title"],
                        )
                except Exception as exc:
                    logger.exception("Telemetry sampling cycle error: %s", exc)
                    database.record_event(
                        severity="CRITICAL",
                        category="SYS.FAILURE",
                        source="AGENT",
                        message=f"Telemetry sampling exception: {exc}",
                        device_id=self.device_id,
                        is_simulated=False,
                        db_path=self.config.db_path,
                    )

                # Drift-free monotonic pacing (re-anchors if host slept/suspended)
                now_mono = time.monotonic()
                next_tick += self.config.sampling_interval
                if next_tick < now_mono - self.config.sampling_interval:
                    next_tick = now_mono + self.config.sampling_interval

                while self.running:
                    remaining = next_tick - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.25, remaining))
        finally:
            self.shutdown(clean=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Digital Black Box Standalone System Monitoring Agent"
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="Sampling interval in seconds (default: 1.0 or BLACKBOX_SAMPLING_INTERVAL)",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=None,
        help="Path to local SQLite vault (default: blackbox.db or BLACKBOX_DB_PATH)",
    )
    parser.add_argument(
        "--identity-file",
        type=str,
        default=None,
        help="Path to persistent device identity JSON file",
    )
    parser.add_argument(
        "--buffer-window",
        type=int,
        default=None,
        help="Rolling telemetry retention window in seconds (default: 300)",
    )
    parser.add_argument(
        "--dedup-window",
        type=float,
        default=None,
        help="Duplicate incident prevention cooldown in seconds (default: 300)",
    )
    parser.add_argument(
        "--watch-process",
        action="append",
        default=None,
        help="Process name to monitor for termination (repeatable or comma-separated)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Collect a single telemetry sample and exit cleanly",
    )
    parser.add_argument(
        "--enable-cloud-sync",
        action="store_true",
        default=None,
        help="Explicitly enable offline-to-cloud synchronization (disabled by default)",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    return parser


def _handle_subcommand(argv: List[str]) -> Optional[int]:
    if not argv or argv[0] not in ("pair", "sync-once", "credentials-status"):
        return None

    cmd = argv[0]
    sub_args = argv[1:]

    if cmd == "pair":
        p = argparse.ArgumentParser(prog="python -m agent pair")
        p.add_argument("--code", required=True, help="Single-use pairing code from Cloud Console")
        p.add_argument("--label", default=None, help="Friendly workstation label")
        p.add_argument("--supabase-url", default=None, help="Override SUPABASE_URL")
        p.add_argument("--publishable-key", default=None, help="Override SUPABASE_PUBLISHABLE_KEY")
        p.add_argument("--db-path", default=None, help="SQLite vault path")
        p.add_argument("--identity-file", default=None, help="Device identity file path")
        p.add_argument("--credential-file", default=None, help="Local device credential file path")
        ns = p.parse_args(sub_args)

        cfg = AgentConfig.from_env(
            overrides={
                "db_path": ns.db_path,
                "identity_file": ns.identity_file,
                "credential_file": ns.credential_file,
                "supabase_url": ns.supabase_url,
                "supabase_publishable_key": ns.publishable_key,
            }
        )
        agent = BlackBoxAgent(config=cfg)
        explicit_pair_url = (
            f"{ns.supabase_url.strip().rstrip('/')}/functions/v1/pair-device"
            if ns.supabase_url
            else None
        )
        try:
            summary = agent.pair_with_code(
                pairing_code=ns.code,
                label=ns.label,
                pair_url=explicit_pair_url,
            )
        except SupabaseError as exc:
            print(f"[PAIRING FAILED] {exc.message} (HTTP {exc.status_code})")
            return 1
        print("[PAIRING SUCCEEDED]")
        print(f"  Cloud Device UUID : {summary['cloud_device_uuid']}")
        print(f"  Agent Device ID   : {summary['agent_device_id']}")
        print(f"  Credential Prefix : {summary['key_prefix']}")
        print(f"  Ingest Endpoint   : {summary['ingest_url']}")
        print("  Note: Set BLACKBOX_CLOUD_SYNC_ENABLED=1 (or pass --enable-cloud-sync) to start uploading.")
        return 0

    if cmd == "credentials-status":
        p = argparse.ArgumentParser(prog="python -m agent credentials-status")
        p.add_argument("--credential-file", default=None)
        ns = p.parse_args(sub_args)
        cfg = AgentConfig.from_env(overrides={"credential_file": ns.credential_file})
        store = DeviceCredentialStore(cfg.credential_file)
        summary = store.redacted_summary()
        for k, v in summary.items():
            print(f"{k}: {v}")
        print(f"cloud_sync_enabled: {cfg.cloud_sync_enabled}")
        return 0

    if cmd == "sync-once":
        p = argparse.ArgumentParser(prog="python -m agent sync-once")
        p.add_argument("--db-path", default=None)
        p.add_argument("--credential-file", default=None)
        p.add_argument("--enable-cloud-sync", action="store_true", default=True)
        ns = p.parse_args(sub_args)
        cfg = AgentConfig.from_env(
            overrides={
                "db_path": ns.db_path,
                "credential_file": ns.credential_file,
                "cloud_sync_enabled": True if ns.enable_cloud_sync else None,
            }
        )
        agent = BlackBoxAgent(config=cfg)
        result = agent.sync_worker.sync_once()
        print(result)
        return 0

    return None


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    sub_rc = _handle_subcommand(raw_argv)
    if sub_rc is not None:
        return sub_rc

    parser = build_arg_parser()
    args = parser.parse_args(raw_argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    watched: Optional[List[str]] = None
    if args.watch_process:
        watched = []
        for entry in args.watch_process:
            watched.extend([p.strip() for p in entry.split(",") if p.strip()])

    overrides: Dict[str, Any] = {
        "sampling_interval": args.interval,
        "db_path": args.db_path,
        "identity_file": args.identity_file,
        "buffer_window_seconds": args.buffer_window,
        "dedup_cooldown_seconds": args.dedup_window,
        "watched_processes": watched,
        "cloud_sync_enabled": True if args.enable_cloud_sync else None,
    }
    config = AgentConfig.from_env(overrides=overrides)
    agent = BlackBoxAgent(config=config)

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s; initiating clean agent shutdown...", signum)
        agent.running = False

    signal.signal(signal.SIGINT, _handle_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_signal)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _handle_signal)

    if args.once:
        agent.run_once()
        return 0

    try:
        agent.run_forever()
    except AgentAlreadyRunningError as exc:
        logger.error("%s", exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
