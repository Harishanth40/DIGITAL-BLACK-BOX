from dataclasses import dataclass, field
import os
from typing import Any, Dict, List, Optional

import database


def _default_disk_path() -> str:
    return os.path.abspath(os.sep)


def _default_identity_file() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "data", "device_identity.json")


def _default_credential_file() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "data", "device_credentials.json")


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _parse_float(value: Optional[str], default: float, minimum: float = 0.0) -> float:
    if value is None or value == "":
        return default
    try:
        parsed = float(value)
        return max(minimum, parsed)
    except ValueError:
        return default


def _parse_int(value: Optional[str], default: int, minimum: int = 1) -> int:
    if value is None or value == "":
        return default
    try:
        parsed = int(value)
        return max(minimum, parsed)
    except ValueError:
        return default


def _parse_csv_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass
class AgentConfig:
    db_path: str = field(default_factory=lambda: database.get_db_path())
    identity_file: str = field(default_factory=_default_identity_file)
    sampling_interval: float = 1.0
    buffer_window_seconds: int = 300
    top_process_limit: int = 8
    process_scan_interval: float = 10.0
    heartbeat_interval_seconds: float = 3.0

    # Resource thresholds & sustained duration requirements
    cpu_warn_threshold: float = 85.0
    cpu_critical_threshold: float = 95.0
    memory_warn_threshold: float = 85.0
    memory_critical_threshold: float = 92.0
    disk_warn_threshold: float = 90.0
    disk_critical_threshold: float = 96.0
    sustained_warn_seconds: float = 15.0
    sustained_critical_seconds: float = 20.0
    recovery_hysteresis: float = 5.0

    # Monitored processes (names only; never command-line arguments)
    watched_processes: List[str] = field(default_factory=list)

    # Restart / interruption detection & duplicate prevention
    unexpected_gap_seconds: float = 30.0
    dedup_cooldown_seconds: float = 300.0

    # Offline cloud sync buffer (DISABLED by default until explicitly enabled & paired)
    credential_file: str = field(default_factory=_default_credential_file)
    cloud_sync_enabled: bool = False
    supabase_url: str = ""
    supabase_publishable_key: str = ""
    cloud_ingest_url: str = ""
    sync_batch_interval_seconds: float = 60.0
    sync_poll_interval_seconds: float = 15.0
    sync_batch_size: int = 25
    cloud_retention_days: int = 14
    max_sync_queue_items: int = 5000

    # Disk mount to inspect
    disk_path: str = field(default_factory=_default_disk_path)

    def __post_init__(self) -> None:
        self.sampling_interval = max(0.2, float(self.sampling_interval))
        self.buffer_window_seconds = max(30, int(self.buffer_window_seconds))
        self.top_process_limit = max(1, min(25, int(self.top_process_limit)))
        self.process_scan_interval = max(1.0, float(self.process_scan_interval))
        self.heartbeat_interval_seconds = max(
            self.sampling_interval, float(self.heartbeat_interval_seconds)
        )
        self.sustained_warn_seconds = max(1.0, float(self.sustained_warn_seconds))
        self.sustained_critical_seconds = max(1.0, float(self.sustained_critical_seconds))
        self.dedup_cooldown_seconds = max(5.0, float(self.dedup_cooldown_seconds))
        self.unexpected_gap_seconds = max(
            5.0, float(self.unexpected_gap_seconds), self.sampling_interval * 5.0
        )
        self.watched_processes = [
            p.strip() for p in self.watched_processes if p and p.strip()
        ]
        self.cloud_sync_enabled = bool(self.cloud_sync_enabled)
        self.sync_batch_interval_seconds = max(5.0, float(self.sync_batch_interval_seconds))
        self.sync_poll_interval_seconds = max(2.0, float(self.sync_poll_interval_seconds))
        self.sync_batch_size = max(1, min(50, int(self.sync_batch_size)))
        self.cloud_retention_days = max(1, min(90, int(self.cloud_retention_days)))

    @classmethod
    def from_env(cls, overrides: Optional[Dict[str, Any]] = None) -> "AgentConfig":
        from cloud.config import load_dotenv_file

        load_dotenv_file()
        env = os.environ
        kwargs: Dict[str, Any] = {
            "db_path": env.get("BLACKBOX_DB_PATH") or database.get_db_path(),
            "identity_file": env.get("BLACKBOX_IDENTITY_FILE")
            or _default_identity_file(),
            "sampling_interval": _parse_float(
                env.get("BLACKBOX_SAMPLING_INTERVAL"), 1.0, minimum=0.2
            ),
            "buffer_window_seconds": _parse_int(
                env.get("BLACKBOX_BUFFER_WINDOW_SECONDS"), 300, minimum=30
            ),
            "top_process_limit": _parse_int(
                env.get("BLACKBOX_TOP_PROCESS_LIMIT"), 8, minimum=1
            ),
            "process_scan_interval": _parse_float(
                env.get("BLACKBOX_PROCESS_SCAN_INTERVAL"), 10.0, minimum=1.0
            ),
            "cpu_warn_threshold": _parse_float(
                env.get("BLACKBOX_CPU_WARN_THRESHOLD"), 85.0, minimum=1.0
            ),
            "cpu_critical_threshold": _parse_float(
                env.get("BLACKBOX_CPU_CRITICAL_THRESHOLD"), 95.0, minimum=1.0
            ),
            "memory_warn_threshold": _parse_float(
                env.get("BLACKBOX_MEMORY_WARN_THRESHOLD"), 85.0, minimum=1.0
            ),
            "memory_critical_threshold": _parse_float(
                env.get("BLACKBOX_MEMORY_CRITICAL_THRESHOLD"), 92.0, minimum=1.0
            ),
            "disk_warn_threshold": _parse_float(
                env.get("BLACKBOX_DISK_WARN_THRESHOLD"), 90.0, minimum=1.0
            ),
            "disk_critical_threshold": _parse_float(
                env.get("BLACKBOX_DISK_CRITICAL_THRESHOLD"), 96.0, minimum=1.0
            ),
            "sustained_warn_seconds": _parse_float(
                env.get("BLACKBOX_SUSTAINED_WARN_SECONDS"), 15.0, minimum=1.0
            ),
            "sustained_critical_seconds": _parse_float(
                env.get("BLACKBOX_SUSTAINED_CRITICAL_SECONDS"), 20.0, minimum=1.0
            ),
            "watched_processes": _parse_csv_list(env.get("BLACKBOX_WATCH_PROCESSES")),
            "unexpected_gap_seconds": _parse_float(
                env.get("BLACKBOX_UNEXPECTED_GAP_SECONDS"), 30.0, minimum=5.0
            ),
            "dedup_cooldown_seconds": _parse_float(
                env.get("BLACKBOX_DEDUP_COOLDOWN_SECONDS"), 300.0, minimum=5.0
            ),
            "credential_file": env.get("BLACKBOX_DEVICE_CREDENTIAL_FILE")
            or _default_credential_file(),
            "cloud_sync_enabled": _parse_bool(
                env.get("BLACKBOX_CLOUD_SYNC_ENABLED"), default=False
            ),
            "supabase_url": env.get("SUPABASE_URL", "").strip(),
            "supabase_publishable_key": env.get("SUPABASE_PUBLISHABLE_KEY", "").strip(),
            "cloud_ingest_url": env.get("BLACKBOX_CLOUD_INGEST_URL", "").strip(),
            "sync_batch_interval_seconds": _parse_float(
                env.get("BLACKBOX_SYNC_BATCH_INTERVAL"), 60.0, minimum=5.0
            ),
            "sync_poll_interval_seconds": _parse_float(
                env.get("BLACKBOX_SYNC_POLL_INTERVAL"), 15.0, minimum=2.0
            ),
            "sync_batch_size": _parse_int(
                env.get("BLACKBOX_SYNC_BATCH_SIZE"), 25, minimum=1
            ),
            "cloud_retention_days": _parse_int(
                env.get("BLACKBOX_CLOUD_RETENTION_DAYS"), 14, minimum=1
            ),
            "max_sync_queue_items": _parse_int(
                env.get("BLACKBOX_MAX_SYNC_QUEUE_ITEMS"), 5000, minimum=10
            ),
            "disk_path": env.get("BLACKBOX_DISK_PATH") or _default_disk_path(),
        }
        if overrides:
            for key, val in overrides.items():
                if val is not None:
                    kwargs[key] = val
        return cls(**kwargs)

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "sampling_interval": self.sampling_interval,
            "buffer_window_seconds": self.buffer_window_seconds,
            "top_process_limit": self.top_process_limit,
            "process_scan_interval": self.process_scan_interval,
            "cpu_warn_threshold": self.cpu_warn_threshold,
            "cpu_critical_threshold": self.cpu_critical_threshold,
            "memory_warn_threshold": self.memory_warn_threshold,
            "memory_critical_threshold": self.memory_critical_threshold,
            "disk_warn_threshold": self.disk_warn_threshold,
            "disk_critical_threshold": self.disk_critical_threshold,
            "sustained_warn_seconds": self.sustained_warn_seconds,
            "sustained_critical_seconds": self.sustained_critical_seconds,
            "watched_processes": list(self.watched_processes),
            "unexpected_gap_seconds": self.unexpected_gap_seconds,
            "dedup_cooldown_seconds": self.dedup_cooldown_seconds,
            "cloud_sync_enabled": self.cloud_sync_enabled,
            "sync_batch_interval_seconds": self.sync_batch_interval_seconds,
            "sync_poll_interval_seconds": self.sync_poll_interval_seconds,
            "sync_batch_size": self.sync_batch_size,
            "cloud_retention_days": self.cloud_retention_days,
            "max_sync_queue_items": self.max_sync_queue_items,
        }
