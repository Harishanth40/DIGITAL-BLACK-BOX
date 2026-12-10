from collections import deque
import time
from typing import Any, Deque, Dict, List, Optional

import database


class RollingTelemetryBuffer:
    """
    Maintains a rolling 5-minute (configurable) real telemetry window in memory
    with local SQLite persistence so incident snapshots and restart recovery
    always draw from actual recorded telemetry.
    """

    def __init__(
        self,
        window_seconds: int = 300,
        device_id: str = "",
        db_path: Optional[str] = None,
    ) -> None:
        self.window_seconds = max(30, int(window_seconds))
        self.device_id = device_id
        self.db_path = db_path
        self._samples: Deque[Dict[str, Any]] = deque()

    def load_from_persistence(
        self, reference_ts: Optional[float] = None
    ) -> List[Dict[str, Any]]:
        """
        Hydrate the in-memory rolling buffer from SQLite. If reference_ts is None,
        loads the most recent window ending at the latest persisted sample (preserving
        pre-crash data if the host was offline longer than 5 minutes).
        """
        recent = database.get_recent_metrics(
            limit=max(600, self.window_seconds * 5),
            device_id=self.device_id or None,
            db_path=self.db_path,
        )
        if not recent:
            self._samples.clear()
            return []

        end_ts = reference_ts if reference_ts is not None else recent[-1]["timestamp"]
        cutoff = end_ts - self.window_seconds
        filtered = [s for s in recent if cutoff <= s["timestamp"] <= end_ts]
        self._samples = deque(filtered)
        return list(self._samples)

    def append(self, sample: Dict[str, Any], persist: bool = True) -> Dict[str, Any]:
        ts = float(sample.get("timestamp", time.time()))
        record = {
            "timestamp": ts,
            "formatted_time": sample.get("formatted_time")
            or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)),
            "cpu_percent": float(sample["cpu_percent"]),
            "memory_percent": float(sample["memory_percent"]),
            "disk_percent": float(sample["disk_percent"]),
            "net_sent": int(sample["net_sent"]),
            "net_recv": int(sample["net_recv"]),
            "processes": list(sample.get("processes", [])),
            "device_id": sample.get("device_id") or self.device_id,
            "boot_time": float(sample.get("boot_time", 0.0)),
        }

        if persist:
            saved = database.record_metric(
                cpu=record["cpu_percent"],
                memory=record["memory_percent"],
                disk=record["disk_percent"],
                net_sent=record["net_sent"],
                net_recv=record["net_recv"],
                processes=record["processes"],
                timestamp=ts,
                device_id=record["device_id"],
                boot_time=record["boot_time"],
                retention_seconds=self.window_seconds,
                db_path=self.db_path,
            )
            record["id"] = saved["id"]

        self._samples.append(record)
        self._trim(ts)
        return record

    def _trim(self, now_ts: float) -> None:
        cutoff = now_ts - self.window_seconds
        while self._samples and self._samples[0]["timestamp"] < cutoff:
            self._samples.popleft()

    def get_window(
        self,
        end_ts: Optional[float] = None,
        window_seconds: Optional[int] = None,
        fallback_to_db: bool = True,
    ) -> List[Dict[str, Any]]:
        win = int(window_seconds) if window_seconds is not None else self.window_seconds
        if end_ts is None:
            end_ts = (
                self._samples[-1]["timestamp"] if self._samples else time.time()
            )
        start_ts = end_ts - win

        in_mem = [
            s for s in self._samples if start_ts <= s["timestamp"] <= end_ts
        ]
        if in_mem or not fallback_to_db:
            return in_mem

        return database.get_metrics_window(
            start_ts=start_ts,
            end_ts=end_ts,
            device_id=self.device_id or None,
            db_path=self.db_path,
        )

    def snapshot_for_incident(
        self,
        incident_ts: float,
        window_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        win = int(window_seconds) if window_seconds is not None else self.window_seconds
        samples = self.get_window(
            end_ts=incident_ts, window_seconds=win, fallback_to_db=True
        )

        history: List[Dict[str, Any]] = []
        for s in samples:
            offset = round(float(s["timestamp"]) - float(incident_ts))
            t_short = time.strftime("%H:%M:%S", time.localtime(s["timestamp"]))
            history.append(
                {
                    "timestamp": s["timestamp"],
                    "offset_seconds": offset,
                    "formatted_time": t_short,
                    "cpu_percent": s["cpu_percent"],
                    "memory_percent": s["memory_percent"],
                    "disk_percent": s["disk_percent"],
                    "net_sent": s["net_sent"],
                    "net_recv": s["net_recv"],
                    "processes": s.get("processes", []),
                }
            )

        cpu_peak = max((h["cpu_percent"] for h in history), default=0.0)
        mem_peak = max((h["memory_percent"] for h in history), default=0.0)
        disk_peak = max((h["disk_percent"] for h in history), default=0.0)
        if len(history) >= 2:
            duration = max(0, round(history[-1]["timestamp"] - history[0]["timestamp"]))
        else:
            duration = 0

        return {
            "cpu_peak": round(cpu_peak, 1),
            "memory_peak": round(mem_peak, 1),
            "disk_peak": round(disk_peak, 1),
            "duration_seconds": duration,
            "window_seconds": win,
            "sample_count": len(history),
            "history": history,
        }

    def __len__(self) -> int:
        return len(self._samples)
