import hashlib
import json
import time
from typing import Any, Dict, List, Optional

import database

SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "cmdline",
    "environ",
    "username",
    "keystroke",
    "private_key",
)


def sanitize_payload(obj: Any) -> Any:
    """
    Recursively strips any keys that could carry credentials, command lines,
    environment variables, or sensitive personal information before local
    offline sync buffering.
    """
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for key, value in obj.items():
            key_lower = str(key).lower()
            if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS):
                continue
            cleaned[key] = sanitize_payload(value)
        return cleaned
    if isinstance(obj, list):
        return [sanitize_payload(item) for item in obj]
    if isinstance(obj, tuple):
        return [sanitize_payload(item) for item in obj]
    return obj


class OfflineSyncBuffer:
    """
    Local SQLite-backed offline outbox for future cloud synchronization.
    Phase 1 strictly buffers payloads locally without transmitting over the network.
    """

    SCHEMA_VERSION = "1.0"

    def __init__(
        self,
        device_id: str,
        max_queue_items: int = 5000,
        db_path: Optional[str] = None,
    ) -> None:
        self.device_id = device_id
        self.max_queue_items = max(1, int(max_queue_items))
        self.db_path = db_path

    def _make_key(self, payload_type: str, unique_ref: str) -> str:
        raw = f"{self.device_id}:{payload_type}:{unique_ref}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def enqueue(
        self,
        payload_type: str,
        unique_ref: str,
        payload: Dict[str, Any],
        timestamp: Optional[float] = None,
    ) -> bool:
        now = timestamp if timestamp is not None else time.time()
        safe_payload = sanitize_payload(payload)
        envelope = {
            "schema_version": self.SCHEMA_VERSION,
            "device_id": self.device_id,
            "payload_type": payload_type,
            "captured_at": now,
            "data": safe_payload,
        }
        key = self._make_key(payload_type, unique_ref)
        return database.enqueue_sync_item(
            device_id=self.device_id,
            payload_type=payload_type,
            idempotency_key=key,
            payload=envelope,
            max_queue_items=self.max_queue_items,
            timestamp=now,
            db_path=self.db_path,
        )

    def enqueue_incident(self, incident: Dict[str, Any]) -> bool:
        if incident.get("is_simulated"):
            # Never queue simulated demo incidents for real cloud sync
            return False
        return self.enqueue(
            payload_type="INCIDENT",
            unique_ref=str(incident["id"]),
            payload=incident,
            timestamp=float(incident.get("timestamp", time.time())),
        )

    def enqueue_event(self, event: Dict[str, Any]) -> bool:
        if event.get("is_simulated"):
            return False
        unique_ref = f"{event.get('id', '')}:{event.get('timestamp', time.time())}:{event.get('category', '')}"
        return self.enqueue(
            payload_type="EVENT",
            unique_ref=unique_ref,
            payload=event,
            timestamp=float(event.get("timestamp", time.time())),
        )

    def enqueue_aggregate(self, summary: Dict[str, Any]) -> bool:
        """
        Queue one clock-aligned telemetry bucket (see agent.aggregator.MinuteAggregator).
        The idempotency anchor is the bucket start, so re-queuing the same bucket after a
        restart is a no-op locally and a harmless duplicate acknowledgement in the cloud.
        """
        window_start = float(summary["window_start"])
        window_end = float(summary["window_end"])
        bucket_seconds = int(summary.get("bucket_seconds") or (window_end - window_start))
        return self.enqueue(
            payload_type="TELEMETRY_BATCH",
            unique_ref=f"agg:{int(window_start)}:{bucket_seconds}",
            payload={k: v for k, v in summary.items() if k != "bucket_seconds"},
            timestamp=window_end,
        )

    def enqueue_telemetry_batch(
        self, samples: List[Dict[str, Any]], timestamp: Optional[float] = None
    ) -> bool:
        if not samples:
            return False
        now = timestamp if timestamp is not None else time.time()
        start_ts = samples[0]["timestamp"]
        end_ts = samples[-1]["timestamp"]
        cpus = [float(s["cpu_percent"]) for s in samples]
        mems = [float(s["memory_percent"]) for s in samples]
        disks = [float(s["disk_percent"]) for s in samples]
        net_sent = sum(int(s.get("net_sent", 0)) for s in samples)
        net_recv = sum(int(s.get("net_recv", 0)) for s in samples)

        summary = {
            "window_start": start_ts,
            "window_end": end_ts,
            "sample_count": len(samples),
            "cpu_avg": round(sum(cpus) / len(cpus), 1),
            "cpu_max": round(max(cpus), 1),
            "memory_avg": round(sum(mems) / len(mems), 1),
            "memory_max": round(max(mems), 1),
            "disk_avg": round(sum(disks) / len(disks), 1),
            "disk_max": round(max(disks), 1),
            "net_sent_bytes": net_sent,
            "net_recv_bytes": net_recv,
        }
        unique_ref = f"{int(start_ts)}-{int(end_ts)}-{len(samples)}"
        return self.enqueue(
            payload_type="TELEMETRY_BATCH",
            unique_ref=unique_ref,
            payload=summary,
            timestamp=now,
        )

    def peek_pending(self, limit: int = 100) -> List[Dict[str, Any]]:
        return database.get_pending_sync_items(limit=limit, db_path=self.db_path)

    def mark_synced(self, item_ids: List[int]) -> int:
        return database.mark_sync_items_status(
            item_ids=item_ids, status="SYNCED", increment_retry=False, db_path=self.db_path
        )

    def mark_failed(self, item_ids: List[int]) -> int:
        return database.mark_sync_items_status(
            item_ids=item_ids, status="FAILED", increment_retry=True, db_path=self.db_path
        )

    def get_stats(self) -> Dict[str, int]:
        return database.get_sync_queue_stats(db_path=self.db_path)
