import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

import psutil

# Strictly allowlisted process fields (never cmdline, environ, username, open_files, etc.)
ALLOWED_PROCESS_FIELDS = frozenset({"pid", "name", "status", "cpu", "mem"})
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
IDLE_PSEUDO_PROCESS_NAMES = frozenset({"system idle process", "system idle", "idle"})


def is_idle_pseudo_process(pid: Any, name: Optional[str]) -> bool:
    """Identifies Windows System Idle Process (PID 0) pseudo-entries representing unused CPU."""
    try:
        if pid is not None and int(pid) == 0:
            return True
    except (TypeError, ValueError):
        pass
    clean = (str(name or "")).strip().lower()
    return clean in IDLE_PSEUDO_PROCESS_NAMES


def sanitize_process_name(raw_name: Optional[str]) -> str:
    if not raw_name:
        return "unknown"
    # Keep basename only in case an OS returns a full path
    cleaned = os.path.basename(str(raw_name).strip())
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned)
    return cleaned[:128] or "unknown"


class SystemTelemetryCollector:
    """
    Captures real host telemetry (CPU, memory, disk, network deltas, top processes,
    and watched process presence) using psutil without collecting any sensitive data.

    CPU / memory / disk / network counters are cheap (~10 ms) and are read on every call
    so the 1 Hz sampling cadence is preserved. The per-process scan is far more expensive
    on hosts with hundreds of processes (measured ~5 s for 330 processes on Windows when
    reading memory for every process), so:

    * the scan is two-pass: pass 1 reads only pid/name/cpu for every process, pass 2 reads
      memory/status for just the top candidates;
    * it runs at most once per ``process_scan_interval`` seconds, and when
      ``start_background_scanner()`` is used it runs on a daemon thread so it can never
      block the sampling loop. ``collect()`` always returns the latest cached result.
    """

    def __init__(
        self,
        disk_path: Optional[str] = None,
        top_process_limit: int = 8,
        watched_processes: Optional[List[str]] = None,
        process_scan_interval: float = 10.0,
    ) -> None:
        self.disk_path = disk_path or os.path.abspath(os.sep)
        self.top_process_limit = max(1, int(top_process_limit))
        self.watched_processes = [
            sanitize_process_name(p) for p in (watched_processes or []) if p and p.strip()
        ]
        self._watched_lookup = {p.lower(): p for p in self.watched_processes}
        self.process_scan_interval = max(0.0, float(process_scan_interval))
        self._last_scan_monotonic: Optional[float] = None
        self._cached_top_procs: List[Dict[str, Any]] = []
        self._cached_watched: Dict[str, List[int]] = {
            name: [] for name in self.watched_processes
        }
        self.last_scan_duration_ms: float = 0.0
        self.scan_count: int = 0
        self._cache_lock = threading.Lock()
        self._scanner_thread: Optional[threading.Thread] = None
        self._scanner_stop = threading.Event()
        self._last_net: Optional[Tuple[int, int]] = self._read_net_totals()
        # Prime psutil CPU percent calculation (non-blocking)
        try:
            psutil.cpu_percent(interval=None)
        except Exception:
            pass

    @staticmethod
    def _read_net_totals() -> Optional[Tuple[int, int]]:
        try:
            counters = psutil.net_io_counters()
            if counters is None:
                return None
            return int(counters.bytes_sent), int(counters.bytes_recv)
        except Exception:
            return None

    def get_boot_time(self) -> float:
        try:
            return float(psutil.boot_time())
        except Exception:
            return 0.0

    # ------------------------------------------------------------------
    # Process scanning (expensive; cached, optionally on a background thread)
    # ------------------------------------------------------------------

    def _scan_due(self) -> bool:
        if self._last_scan_monotonic is None:
            return True
        return (time.monotonic() - self._last_scan_monotonic) >= self.process_scan_interval

    def _scan_processes(self) -> Tuple[List[Dict[str, Any]], Dict[str, List[int]]]:
        started = time.monotonic()
        cpu_cores = max(1, psutil.cpu_count(logical=True) or 1)
        candidates: List[Tuple[float, Any, str, int]] = []
        watched_pids: Dict[str, List[int]] = {name: [] for name in self.watched_processes}

        # Pass 1: cheapest possible attributes for every process (safe, non-PII fields only)
        for proc in psutil.process_iter(["pid", "name", "cpu_percent"]):
            try:
                info = proc.info
                raw_name = info.get("name")
                if not raw_name:
                    continue
                safe_name = sanitize_process_name(raw_name)
                pid = int(info.get("pid", 0))
                if is_idle_pseudo_process(pid, safe_name):
                    continue
                raw_cpu = info.get("cpu_percent")
                norm_cpu = (
                    round(min(100.0, max(0.0, float(raw_cpu) / cpu_cores)), 1)
                    if raw_cpu is not None
                    else 0.0
                )

                # Match watched process names case-insensitively (with or without .exe)
                lower_name = safe_name.lower()
                lower_stem = (
                    lower_name[:-4] if lower_name.endswith(".exe") else lower_name
                )
                for key, canonical in self._watched_lookup.items():
                    key_stem = key[:-4] if key.endswith(".exe") else key
                    if lower_name == key or lower_stem == key_stem:
                        watched_pids[canonical].append(pid)

                candidates.append((norm_cpu, proc, safe_name, pid))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        candidates.sort(key=lambda item: item[0], reverse=True)

        # Pass 2: memory/status only for a small candidate set (the expensive calls)
        procs: List[Dict[str, Any]] = []
        for norm_cpu, proc, safe_name, pid in candidates[: self.top_process_limit * 3]:
            try:
                norm_mem = round(min(100.0, max(0.0, float(proc.memory_percent()))), 1)
                status = str(proc.status() or "unknown")[:32]
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                norm_mem, status = 0.0, "unknown"
            procs.append(
                {
                    "pid": pid,
                    "name": safe_name,
                    "status": status,
                    "cpu": norm_cpu,
                    "mem": norm_mem,
                }
            )

        procs.sort(key=lambda item: (item["cpu"], item["mem"]), reverse=True)
        for name in watched_pids:
            watched_pids[name].sort()

        self.last_scan_duration_ms = round((time.monotonic() - started) * 1000.0, 1)
        self.scan_count += 1
        return procs[: self.top_process_limit], watched_pids

    def _refresh_cache(self) -> None:
        top, watched = self._scan_processes()
        with self._cache_lock:
            self._cached_top_procs = top
            self._cached_watched = watched
            self._last_scan_monotonic = time.monotonic()

    def start_background_scanner(self) -> None:
        """Populate the cache once, then keep it fresh on a daemon thread."""
        if self._scanner_thread is not None and self._scanner_thread.is_alive():
            return
        self._refresh_cache()
        self._scanner_stop.clear()

        def _loop() -> None:
            while not self._scanner_stop.wait(self.process_scan_interval):
                try:
                    self._refresh_cache()
                except Exception:
                    # A failed scan keeps the previous cache; sampling is never interrupted.
                    pass

        self._scanner_thread = threading.Thread(
            target=_loop, name="bb-process-scanner", daemon=True
        )
        self._scanner_thread.start()

    def stop_background_scanner(self) -> None:
        self._scanner_stop.set()
        thread = self._scanner_thread
        if thread is not None:
            thread.join(timeout=2.0)
        self._scanner_thread = None

    def collect(self, timestamp: Optional[float] = None) -> Dict[str, Any]:
        now = float(timestamp) if timestamp is not None else time.time()
        formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))

        cpu = round(float(psutil.cpu_percent(interval=None)), 1)
        mem = round(float(psutil.virtual_memory().percent), 1)
        try:
            disk = round(float(psutil.disk_usage(self.disk_path).percent), 1)
        except Exception:
            disk = 0.0

        cur_net = self._read_net_totals()
        if cur_net is not None and self._last_net is not None:
            net_sent = max(0, cur_net[0] - self._last_net[0])
            net_recv = max(0, cur_net[1] - self._last_net[1])
        else:
            net_sent = 0
            net_recv = 0
        if cur_net is not None:
            self._last_net = cur_net

        # Without the background scanner (one-shot runs, tests) refresh inline when due.
        if self._scanner_thread is None and self._scan_due():
            self._refresh_cache()

        with self._cache_lock:
            top_procs = [dict(p) for p in self._cached_top_procs]
            watched = {name: list(pids) for name, pids in self._cached_watched.items()}

        return {
            "timestamp": now,
            "formatted_time": formatted_time,
            "cpu_percent": cpu,
            "memory_percent": mem,
            "disk_percent": disk,
            "net_sent": int(net_sent),
            "net_recv": int(net_recv),
            "processes": top_procs,
            "watched_processes": watched,
            "boot_time": self.get_boot_time(),
        }
