"""
Phase 4 Cloud Incident Reconstruction, Five-Minute Time Machine, & Deterministic Analysis.

Core forensic guarantees:
- Operates strictly on actual recorded cloud snapshots, events, and device metadata.
- Explicitly distinguishes detection time, last recorded heartbeat, interruption onset,
  and missing telemetry intervals; never misreports 100% coverage over a blackout gap.
- Never fabricates missing telemetry or interpolates across recording gaps.
- Excludes Windows System Idle Process (PID 0) from resource-consuming process rankings,
  correlations, suspected factors, and relationship graphs.
- Aggregates multi-PID process CPU/RAM consistently per sample so avg <= peak always holds.
- Treats agent network fields (`net_sent`, `net_recv`) as per-sample byte deltas (no double-
  differencing) and divides by actual floating-point elapsed seconds for throughput.
- Never displays simulated incidents as real cloud incidents.
"""

from datetime import datetime, timezone
import math
import re
from statistics import median
from typing import Any, Dict, List, Optional, Tuple

from cloud.dashboard import epoch_to_iso_utc, parse_iso_utc

RECONSTRUCTION_ENGINE_VERSION = "4.2"
_SUMMARY_GAP_RE = re.compile(
    r"(?:telemetry|observed)\s+gap:\s*(\d+(?:\.\d+)?)\s*s", re.IGNORECASE
)

ALLOWED_VERIFICATION_STATUSES = ("CONFIRMED", "OBSERVED", "SUSPECTED")
ALLOWED_SEVERITIES = ("INFO", "WARN", "CRITICAL")

# Thresholds matching agent/config.py defaults for deterministic anomaly summaries
CPU_WARN_THRESHOLD = 80.0
CPU_CRITICAL_THRESHOLD = 95.0
MEM_WARN_THRESHOLD = 85.0
MEM_CRITICAL_THRESHOLD = 92.0
DISK_WARN_THRESHOLD = 88.0
DISK_CRITICAL_THRESHOLD = 96.0

IDLE_PROCESS_NAMES = frozenset({"system idle process", "system idle", "idle"})

SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "secret_hash",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "jwt",
    "api_key",
    "apikey",
    "service_role",
    "private_key",
    "credential",
    "keystroke",
    "clipboard",
    "ssn",
    "credit_card",
    "cmdline",
    "environ",
    "env_vars",
)

FORENSIC_DISCLAIMER = (
    "Deterministic correlation of recorded telemetry and system events. "
    "Does not establish definitive root cause without corroborating OS, kernel, or application logs."
)

_DETECTION_MESSAGE_HINTS = (
    "stopped without clean shutdown",
    "boot timestamp changed",
    "unexpected system restart",
    "monitoring interruption",
    "agent interruption",
)


def is_system_idle_process(pid: Any, name: Any) -> bool:
    """Returns True for Windows System Idle Process (PID 0) idle-time pseudo-processes."""
    try:
        if pid is not None and not isinstance(pid, bool) and int(pid) == 0:
            return True
    except (TypeError, ValueError):
        pass
    clean_name = str(name or "").strip().lower()
    return clean_name in IDLE_PROCESS_NAMES


def sanitize_text(value: Any, max_len: int = 500, allow_newlines: bool = False) -> str:
    """Strips control characters and bounds length for safe UI/JSON/PDF rendering."""
    if value is None:
        return ""
    raw = str(value)
    out_chars: List[str] = []
    for ch in raw:
        code = ord(ch)
        if allow_newlines and ch == "\n":
            out_chars.append("\n")
        elif ch in ("\t", "\r"):
            out_chars.append(" ")
        elif code >= 32 and code != 127:
            out_chars.append(ch)
    cleaned = "".join(out_chars).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def is_simulated_incident_record(incident: Optional[Dict[str, Any]]) -> bool:
    """Defense-in-depth check blocking simulated records from ever rendering as cloud incidents."""
    if not isinstance(incident, dict):
        return True
    if incident.get("is_simulated") is True:
        return True
    if str(incident.get("origin") or "").strip().upper() == "SIMULATED":
        return True
    if str(incident.get("verification_status") or "").strip().upper() == "SIMULATED":
        return True
    local_id = str(incident.get("local_incident_id") or incident.get("id") or "").strip().upper()
    if local_id.startswith("SIM"):
        return True
    title = str(incident.get("title") or "").strip().upper()
    if "SIMULATED" in title:
        return True
    return False


def strip_sensitive_fields(obj: Any, depth: int = 0) -> Any:
    """Recursively removes any keys whose names match credential/secret/PII patterns."""
    if depth > 10:
        return "[TRUNCATED]"
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            key_lower = str(k).strip().lower()
            if any(tok in key_lower for tok in SENSITIVE_KEY_TOKENS):
                continue
            cleaned[str(k)] = strip_sensitive_fields(v, depth + 1)
        return cleaned
    if isinstance(obj, list):
        return [strip_sensitive_fields(item, depth + 1) for item in obj]
    if isinstance(obj, str):
        return sanitize_text(obj, max_len=2000, allow_newlines=True)
    return obj


def _safe_float(
    val: Any, min_val: Optional[float] = None, max_val: Optional[float] = None
) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if math.isnan(num) or math.isinf(num):
        return None
    if min_val is not None:
        num = max(min_val, num)
    if max_val is not None:
        num = min(max_val, num)
    return num


def _safe_int(val: Any, min_val: Optional[int] = None) -> Optional[int]:
    num = _safe_float(val)
    if num is None:
        return None
    ival = int(round(num))
    if min_val is not None:
        ival = max(min_val, ival)
    return ival


def _parse_any_timestamp(val: Any) -> Optional[float]:
    num = _safe_float(val, min_val=1.0)
    if num is not None:
        return num
    if isinstance(val, str):
        return parse_iso_utc(val)
    return None


def _utc_hms(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%H:%M:%S")


def _epoch_to_iso_utc_precise(ts: float) -> str:
    dt = datetime.fromtimestamp(float(ts), tz=timezone.utc)
    ms = int(round(dt.microsecond / 1000.0))
    if ms >= 1000:
        dt = datetime.fromtimestamp(float(ts) + 0.001, tz=timezone.utc)
        ms = 0
    if ms > 0:
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{ms:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_processes(raw_procs: Any) -> Tuple[List[Dict[str, Any]], int]:
    """
    Validates allowlisted process fields and excludes Windows System Idle Process (PID 0)
    so idle CPU capacity is never treated as resource consumption.
    """
    if not isinstance(raw_procs, list):
        return [], 0
    out: List[Dict[str, Any]] = []
    idle_filtered = 0
    for p in raw_procs[:30]:
        if not isinstance(p, dict):
            continue
        pid = _safe_int(p.get("pid"), min_val=0)
        name = sanitize_text(p.get("name") or "unknown", max_len=120)
        if is_system_idle_process(pid, name):
            idle_filtered += 1
            continue
        cpu = _safe_float(
            p.get("cpu") if "cpu" in p else p.get("cpu_percent"),
            min_val=0.0,
            max_val=100.0,
        )
        mem = _safe_float(
            p.get("mem") if "mem" in p else p.get("memory_percent"),
            min_val=0.0,
            max_val=100.0,
        )
        status = sanitize_text(p.get("status") or "", max_len=32)
        out.append(
            {
                "pid": pid if pid is not None else 0,
                "name": name or "unknown",
                "cpu": round(cpu, 1) if cpu is not None else 0.0,
                "mem": round(mem, 1) if mem is not None else 0.0,
                "status": status,
            }
        )
    return out, idle_filtered


def normalize_cloud_telemetry_series(
    raw_series: Any,
    detection_ts: float,
    window_seconds: int = 300,
    last_heartbeat_ts: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Normalizes recorded snapshot telemetry strictly anchored to `detection_ts` (T-0s).

    - Always derives canonical `offset_seconds = round(sample_ts - detection_ts)` when a
      real sample timestamp is present so pre-interruption samples are never falsely pinned
      to T-0s.
    - Never fabricates missing samples or metrics.
    - Treats `net_sent` and `net_recv` as per-sample byte deltas (never double-differenced)
      and divides by actual floating-point elapsed seconds (`curr.timestamp - prev.timestamp`)
      when consecutive samples are adjacent (preserving None at sample 0 and across gaps).
    - Excludes Windows System Idle Process (PID 0).
    """
    if not isinstance(raw_series, list):
        return [], 0

    fallback_ref_ts = (
        last_heartbeat_ts
        if (last_heartbeat_ts is not None and last_heartbeat_ts > 0)
        else detection_ts
    )
    anchor_shift = (
        max(0, int(round(detection_ts - fallback_ref_ts)))
        if detection_ts > 0 and fallback_ref_ts > 0
        else 0
    )
    min_allowed_offset = -(max(30, int(window_seconds)) + anchor_shift + 180)

    by_stamp: Dict[float, Dict[str, Any]] = {}
    total_idle_filtered = 0

    for raw in raw_series:
        if not isinstance(raw, dict):
            continue
        raw_offset = _safe_float(raw.get("offset_seconds"))
        sample_ts = _parse_any_timestamp(raw.get("timestamp"))

        if sample_ts is not None:
            offset_sec = int(round(sample_ts - detection_ts)) if detection_ts > 0 else int(round(raw_offset or 0))
        elif raw_offset is not None:
            sample_ts = fallback_ref_ts + raw_offset
            offset_sec = int(round(sample_ts - detection_ts)) if detection_ts > 0 else int(round(raw_offset))
        else:
            continue

        if offset_sec < min_allowed_offset or offset_sec > 60:
            continue

        cpu = _safe_float(raw.get("cpu_percent"), 0.0, 100.0)
        mem = _safe_float(raw.get("memory_percent"), 0.0, 100.0)
        disk = _safe_float(raw.get("disk_percent"), 0.0, 100.0)
        net_sent = _safe_int(raw.get("net_sent"), min_val=0)
        net_recv = _safe_int(raw.get("net_recv"), min_val=0)
        procs, idle_cnt = _sanitize_processes(raw.get("processes"))
        total_idle_filtered += idle_cnt

        ts_key = round(sample_ts, 3)
        by_stamp[ts_key] = {
            "offset_seconds": offset_sec,
            "timestamp": ts_key,
            "timestamp_iso": epoch_to_iso_utc(sample_ts),
            "formatted_time": _utc_hms(sample_ts),
            "elapsed_seconds": None,
            "cpu_percent": round(cpu, 1) if cpu is not None else None,
            "memory_percent": round(mem, 1) if mem is not None else None,
            "disk_percent": round(disk, 1) if disk is not None else None,
            "net_sent": net_sent,
            "net_recv": net_recv,
            "net_sent_kbps": None,
            "net_recv_kbps": None,
            "processes": procs,
        }

    series = [by_stamp[k] for k in sorted(by_stamp.keys())]

    # Estimate nominal sampling cadence without letting large internal gaps skew the median,
    # keeping gap-breaking consistent with `analyze_recording_coverage`.
    deltas = [
        series[i]["timestamp"] - series[i - 1]["timestamp"]
        for i in range(1, len(series))
        if (series[i]["timestamp"] - series[i - 1]["timestamp"]) > 0.05
    ]
    normal_deltas = [d for d in deltas if d <= 10.0]
    med_dt = (
        float(median(normal_deltas))
        if normal_deltas
        else (float(min(deltas)) if deltas else 1.0)
    )
    cadence_clamped = max(1.0, min(5.0, med_dt))
    max_adjacent_dt = max(6.0, min(15.0, round(cadence_clamped * 4.0, 1)))

    # Derive throughput (KB/s) strictly from per-sample byte deltas / actual float elapsed seconds.
    # Sample 0, sub-0.5s concurrent-agent jitter pairs, and post-gap samples keep None.
    for idx in range(1, len(series)):
        prev = series[idx - 1]
        curr = series[idx]
        dt = float(curr["timestamp"]) - float(prev["timestamp"])
        if 0.5 <= dt <= max_adjacent_dt:
            curr["elapsed_seconds"] = round(dt, 3)
            if curr["net_sent"] is not None:
                curr["net_sent_kbps"] = round((curr["net_sent"] / dt) / 1024.0, 2)
            if curr["net_recv"] is not None:
                curr["net_recv_kbps"] = round((curr["net_recv"] / dt) / 1024.0, 2)

    return series, total_idle_filtered


def normalize_cloud_events(
    raw_events: Any,
    detection_ts: float,
    last_heartbeat_ts: Optional[float] = None,
    window_seconds: int = 300,
    incident_summary: str = "",
) -> List[Dict[str, Any]]:
    """
    Normalizes timeline events onto the canonical detection-anchored UTC timeline.

    Handles legacy snapshots where pre-interruption events were offset relative to
    `last_heartbeat_ts` while `occurred_at` recorded `detection_ts`, ensuring timeline
    timestamps match telemetry, JSON, PDF, graphs, and Time Machine consistently.
    """
    if not isinstance(raw_events, list):
        raw_events = []

    anchor_shift = 0
    if last_heartbeat_ts is not None and detection_ts > 0 and (detection_ts - last_heartbeat_ts) > 5.0:
        anchor_shift = int(round(detection_ts - last_heartbeat_ts))

    parsed_offsets = [
        _safe_int(ev.get("offset_seconds") if "offset_seconds" in ev else ev.get("offset"))
        for ev in raw_events
        if isinstance(ev, dict)
    ]
    valid_offsets = [o for o in parsed_offsets if o is not None]
    # Detect whether raw offsets were anchored to last_heartbeat_ts (all >= -window_seconds)
    events_anchored_to_heartbeat = bool(
        anchor_shift > 5
        and valid_offsets
        and min(valid_offsets) >= -(int(window_seconds) + 10)
    )

    summary_lower = (incident_summary or "").strip().lower()
    events: List[Dict[str, Any]] = []
    has_heartbeat_milestone = False

    for idx, ev in enumerate(raw_events):
        if not isinstance(ev, dict):
            continue
        raw_off = _safe_int(
            ev.get("offset_seconds") if "offset_seconds" in ev else ev.get("offset")
        )
        if raw_off is None:
            raw_off = 0
        order = _safe_int(ev.get("event_order"))
        if order is None:
            order = idx
        sev = str(ev.get("severity") or "INFO").strip().upper()
        if sev not in ALLOWED_SEVERITIES:
            sev = "INFO"
        cat = sanitize_text(ev.get("category") or "SYSTEM", max_len=64)
        msg = sanitize_text(ev.get("message") or ev.get("event") or "", max_len=1000)
        msg_lower = msg.lower()

        if events_anchored_to_heartbeat and last_heartbeat_ts is not None:
            is_detection_trigger = raw_off == 0 and (
                (summary_lower and summary_lower[:40] in msg_lower)
                or any(hint in msg_lower for hint in _DETECTION_MESSAGE_HINTS)
            )
            if is_detection_trigger:
                ev_ts = detection_ts
                canon_offset = 0
            else:
                ev_ts = last_heartbeat_ts + raw_off
                canon_offset = int(round(ev_ts - detection_ts))
                if abs(canon_offset + anchor_shift) <= 2:
                    has_heartbeat_milestone = True
        else:
            ev_ts = detection_ts + raw_off
            canon_offset = raw_off

        events.append(
            {
                "event_order": order,
                "offset_seconds": canon_offset,
                "event_time": _utc_hms(ev_ts) if ev_ts > 0 else sanitize_text(ev.get("event_time") or "--", max_len=32),
                "timestamp_iso": epoch_to_iso_utc(ev_ts) if ev_ts > 0 else "",
                "category": cat,
                "severity": sev,
                "message": msg,
            }
        )

    # Explicitly annotate the last recorded heartbeat milestone when a blackout separates it from detection
    if anchor_shift > 5 and last_heartbeat_ts is not None and not has_heartbeat_milestone:
        hb_iso = epoch_to_iso_utc(last_heartbeat_ts)
        det_iso = epoch_to_iso_utc(detection_ts)
        events.append(
            {
                "event_order": len(events),
                "offset_seconds": -anchor_shift,
                "event_time": _utc_hms(last_heartbeat_ts),
                "timestamp_iso": hb_iso,
                "category": "TELEMETRY",
                "severity": "WARN",
                "message": (
                    f"Last recorded heartbeat at {hb_iso}; interruption onset occurred after this sample, "
                    f"creating a {anchor_shift}s missing telemetry interval until detection at {det_iso}."
                ),
            }
        )

    events.sort(key=lambda e: (e["offset_seconds"], e["event_order"]))
    for i, e in enumerate(events):
        e["event_order"] = i
    return events


def analyze_recording_coverage(
    series: List[Dict[str, Any]],
    detection_ts: float,
    configured_window_seconds: int = 300,
    last_heartbeat_ts: Optional[float] = None,
    has_interruption_context: bool = False,
) -> Dict[str, Any]:
    """
    Audits exact recording completeness across BOTH:
    1. The detection-anchored configured window (`[-configured_window_seconds, 0]`) —
       guaranteeing 100% is NEVER reported when a trailing interruption blackout exists.
    2. The full investigation timeline (`[timeline_start_offset, 0]`) preserving full
       pre-interruption telemetry alongside the exact missing telemetry interval.
    """
    win = max(30, min(3600, int(configured_window_seconds or 300)))
    available_metrics = {
        "cpu": any(s.get("cpu_percent") is not None for s in series),
        "memory": any(s.get("memory_percent") is not None for s in series),
        "disk": any(s.get("disk_percent") is not None for s in series),
        "network": any(
            s.get("net_sent") is not None or s.get("net_recv") is not None
            for s in series
        ),
        "processes": any(bool(s.get("processes")) for s in series),
    }

    det_iso = epoch_to_iso_utc(detection_ts) if detection_ts > 0 else ""

    if not series:
        win_start_iso = epoch_to_iso_utc(detection_ts - win) if detection_ts > 0 else ""
        return {
            "window_seconds": win,
            "configured_window_seconds": win,
            "timeline_start_offset": -win,
            "timeline_span_seconds": win,
            "recorded_samples": 0,
            "expected_samples": win,
            "cadence_seconds": None,
            "earliest_offset": None,
            "latest_offset": None,
            "pre_interruption_span_seconds": 0,
            "covered_seconds": 0,
            "missing_seconds": win,
            "coverage_percent": 0.0,
            "detection_window_coverage_percent": 0.0,
            "timeline_coverage_percent": 0.0,
            "total_timeline_missing_seconds": win,
            "is_complete": False,
            "recording_status": "UNAVAILABLE",
            "missing_intervals": [
                {
                    "start_offset": -win,
                    "end_offset": 0,
                    "start_utc": win_start_iso,
                    "end_utc": det_iso,
                    "duration_seconds": win,
                    "kind": "NO_DATA",
                    "reason": "No pre-incident telemetry samples were stored in this snapshot.",
                }
            ],
            "available_metrics": available_metrics,
        }

    offsets = [int(s["offset_seconds"]) for s in series]
    stamps = [float(s["timestamp"]) for s in series]
    earliest_off = offsets[0]
    latest_off = offsets[-1]
    earliest_ts = stamps[0]
    latest_ts = stamps[-1]

    timeline_start_offset = min(-win, earliest_off)
    timeline_span_seconds = abs(timeline_start_offset)

    positive_deltas = [
        stamps[i] - stamps[i - 1]
        for i in range(1, len(stamps))
        if (stamps[i] - stamps[i - 1]) > 0.05
    ]
    # Exclude large recording blackouts (>10s) when estimating nominal sampling cadence
    # so an internal gap in a sparse snapshot cannot inflate gap_threshold and hide itself.
    normal_deltas = [d for d in positive_deltas if d <= 10.0]
    if normal_deltas:
        cadence = float(median(normal_deltas))
    elif positive_deltas:
        cadence = float(min(positive_deltas))
    else:
        cadence = 1.0
    cadence_clamped = max(1.0, min(5.0, cadence))
    gap_threshold = max(6.0, min(15.0, round(cadence_clamped * 4.0, 1)))

    missing_intervals: List[Dict[str, Any]] = []

    # 1. Leading unrecorded window (start of timeline -> earliest recorded sample)
    if earliest_off > timeline_start_offset + gap_threshold:
        dur = earliest_off - timeline_start_offset
        start_iso = epoch_to_iso_utc(detection_ts + timeline_start_offset) if detection_ts > 0 else ""
        end_iso = epoch_to_iso_utc(earliest_ts)
        missing_intervals.append(
            {
                "start_offset": timeline_start_offset,
                "end_offset": earliest_off,
                "start_utc": start_iso,
                "end_utc": end_iso,
                "duration_seconds": dur,
                "kind": "LEADING_UNRECORDED",
                "reason": (
                    f"Recording began at {end_iso} (T{earliest_off}s), {dur}s after window start; "
                    "earlier host telemetry was not present in the rolling buffer."
                ),
            }
        )

    # 2. Internal gaps between consecutive recorded samples
    for i in range(1, len(stamps)):
        dt = stamps[i] - stamps[i - 1]
        if dt > gap_threshold:
            dur = max(1, int(round(dt)))
            s_iso = epoch_to_iso_utc(stamps[i - 1])
            e_iso = epoch_to_iso_utc(stamps[i])
            missing_intervals.append(
                {
                    "start_offset": offsets[i - 1],
                    "end_offset": offsets[i],
                    "start_utc": s_iso,
                    "end_utc": e_iso,
                    "duration_seconds": dur,
                    "kind": "INTERNAL_GAP",
                    "reason": (
                        f"Telemetry gap of {dur}s between {s_iso} (T{offsets[i - 1]}s) and "
                        f"{e_iso} (T{offsets[i]}s); values are not interpolated."
                    ),
                }
            )

    # 3. Trailing blackout between last recorded sample/heartbeat and detection time (T-0s)
    tail_gap_sec = (
        max(0.0, detection_ts - latest_ts)
        if detection_ts > 0
        else max(0.0, float(-latest_off))
    )
    if tail_gap_sec > gap_threshold:
        dur = max(1, int(round(tail_gap_sec)))
        start_off = min(-1, latest_off)
        last_iso = epoch_to_iso_utc(latest_ts)
        is_interruption = bool(
            has_interruption_context
            and last_heartbeat_ts is not None
            and detection_ts > 0
            and (detection_ts - last_heartbeat_ts) > gap_threshold
        )
        missing_intervals.append(
            {
                "start_offset": start_off,
                "end_offset": 0,
                "start_utc": last_iso,
                "end_utc": det_iso,
                "duration_seconds": dur,
                "kind": "INTERRUPTION_GAP" if is_interruption else "TRAILING_UNRECORDED",
                "reason": (
                    f"Missing telemetry interval of {dur}s from last recorded heartbeat ({last_iso}, T{start_off}s) "
                    f"to incident detection ({det_iso}, T-0s). Interruption onset occurred after {last_iso}."
                ),
            }
        )

    # Full timeline coverage [timeline_start_offset, 0]
    total_timeline_missing = min(
        timeline_span_seconds, sum(int(g["duration_seconds"]) for g in missing_intervals)
    )
    if len(series) == 1:
        timeline_covered = min(timeline_span_seconds, max(1, int(round(cadence_clamped))))
        total_timeline_missing = max(0, timeline_span_seconds - timeline_covered)
    else:
        timeline_covered = max(0, timeline_span_seconds - total_timeline_missing)
    timeline_coverage_pct = round(
        (timeline_covered / max(1, timeline_span_seconds)) * 100.0, 1
    )

    # Detection-anchored configured window coverage [-win, 0] (NEVER falsely 100% when tail gap exists!)
    det_window_missing = 0
    for g in missing_intervals:
        lo = max(-win, int(g["start_offset"]))
        hi = min(0, int(g["end_offset"]))
        if hi > lo:
            det_window_missing += hi - lo
    samples_in_det_win = [s for s in series if -win <= int(s["offset_seconds"]) <= 0]
    if not samples_in_det_win:
        det_window_covered = 0
        det_window_missing = win
    elif len(samples_in_det_win) == 1:
        det_window_covered = min(win, max(1, int(round(cadence_clamped))))
        det_window_missing = max(0, win - det_window_covered)
    else:
        det_window_missing = min(win, det_window_missing)
        det_window_covered = max(0, win - det_window_missing)

    det_window_coverage_pct = round((det_window_covered / max(1, win)) * 100.0, 1)
    expected_samples = max(1, int(round(timeline_span_seconds / cadence_clamped)))
    pre_interruption_span = max(0, int(round(latest_ts - earliest_ts)))

    is_complete = (
        len(missing_intervals) == 0
        and det_window_coverage_pct >= 90.0
        and len(samples_in_det_win) >= 5
    )

    if is_complete:
        recording_status = "COMPLETE"
    elif det_window_coverage_pct >= 50.0 and len(series) >= 10:
        recording_status = "PARTIAL"
    elif det_window_coverage_pct > 0.0 or len(series) > 0:
        recording_status = "PARTIAL" if timeline_coverage_pct >= 50.0 and len(series) >= 10 else "SPARSE"
    else:
        recording_status = "UNAVAILABLE"

    return {
        "window_seconds": timeline_span_seconds,
        "configured_window_seconds": win,
        "timeline_start_offset": timeline_start_offset,
        "timeline_span_seconds": timeline_span_seconds,
        "recorded_samples": len(series),
        "samples_in_detection_window": len(samples_in_det_win),
        "expected_samples": expected_samples,
        "cadence_seconds": round(cadence, 2),
        "earliest_offset": earliest_off,
        "latest_offset": latest_off,
        "pre_interruption_span_seconds": pre_interruption_span,
        "covered_seconds": det_window_covered,
        "missing_seconds": det_window_missing,
        "coverage_percent": det_window_coverage_pct,
        "detection_window_coverage_percent": det_window_coverage_pct,
        "timeline_coverage_percent": timeline_coverage_pct,
        "total_timeline_missing_seconds": total_timeline_missing,
        "is_complete": is_complete,
        "recording_status": recording_status,
        "missing_intervals": missing_intervals,
        "available_metrics": available_metrics,
    }


def _summarize_metric(
    series: List[Dict[str, Any]],
    key: str,
    warn_threshold: float,
    crit_threshold: float,
) -> Dict[str, Any]:
    points = [
        (int(s["offset_seconds"]), float(s["timestamp"]), float(s[key]))
        for s in series
        if s.get(key) is not None
    ]
    if not points:
        return {
            "available": False,
            "sample_count": 0,
            "baseline": None,
            "avg": None,
            "peak": None,
            "peak_offset": None,
            "peak_timestamp_iso": None,
            "delta_from_baseline": None,
            "warn_samples": 0,
            "critical_samples": 0,
            "warn_duration_seconds": 0,
            "critical_duration_seconds": 0,
        }

    values = [p[2] for p in points]
    baseline_slice = values[: max(1, len(values) // 5)]
    baseline = round(sum(baseline_slice) / len(baseline_slice), 1)
    avg_val = round(sum(values) / len(values), 1)
    peak_offset, peak_ts, peak_val = max(points, key=lambda p: p[2])
    peak_val = round(peak_val, 1)

    warn_samples = sum(1 for _, _, v in points if v >= warn_threshold)
    crit_samples = sum(1 for _, _, v in points if v >= crit_threshold)

    warn_dur = 0.0
    crit_dur = 0.0
    for i, (_, ts, val) in enumerate(points):
        step = 1.0
        if i > 0:
            dt = ts - points[i - 1][1]
            step = dt if 0.05 <= dt <= 10.0 else 1.0
        if val >= warn_threshold:
            warn_dur += step
        if val >= crit_threshold:
            crit_dur += step

    return {
        "available": True,
        "sample_count": len(points),
        "baseline": baseline,
        "avg": avg_val,
        "peak": peak_val,
        "peak_offset": peak_offset,
        "peak_timestamp_iso": epoch_to_iso_utc(peak_ts),
        "delta_from_baseline": round(peak_val - baseline, 1),
        "warn_samples": warn_samples,
        "critical_samples": crit_samples,
        "warn_duration_seconds": int(round(warn_dur)),
        "critical_duration_seconds": int(round(crit_dur)),
    }


def _summarize_network(series: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Summarizes per-sample network byte deltas (`net_sent`, `net_recv`) directly by summing
    byte deltas across recorded samples (never double-differencing) and reporting peak
    throughput derived from actual elapsed time between adjacent samples.
    """
    sent_vals = [int(s["net_sent"]) for s in series if s.get("net_sent") is not None]
    recv_vals = [int(s["net_recv"]) for s in series if s.get("net_recv") is not None]
    if not sent_vals and not recv_vals:
        return {
            "available": False,
            "semantics": "per_sample_byte_delta",
            "total_sent_bytes": None,
            "total_recv_bytes": None,
            "peak_tx_kbps": None,
            "peak_rx_kbps": None,
            "peak_offset": None,
            "rate_samples": 0,
        }

    total_sent = sum(sent_vals) if sent_vals else None
    total_recv = sum(recv_vals) if recv_vals else None

    tx_rates = [
        (int(s["offset_seconds"]), float(s["net_sent_kbps"]))
        for s in series
        if s.get("net_sent_kbps") is not None
    ]
    rx_rates = [
        (int(s["offset_seconds"]), float(s["net_recv_kbps"]))
        for s in series
        if s.get("net_recv_kbps") is not None
    ]
    peak_tx = max(tx_rates, key=lambda x: x[1]) if tx_rates else None
    peak_rx = max(rx_rates, key=lambda x: x[1]) if rx_rates else None

    peak_offset = None
    if peak_rx and (not peak_tx or peak_rx[1] >= peak_tx[1]):
        peak_offset = peak_rx[0]
    elif peak_tx:
        peak_offset = peak_tx[0]

    return {
        "available": True,
        "semantics": "per_sample_byte_delta",
        "total_sent_bytes": total_sent,
        "total_recv_bytes": total_recv,
        "peak_tx_kbps": round(peak_tx[1], 2) if peak_tx else None,
        "peak_rx_kbps": round(peak_rx[1], 2) if peak_rx else None,
        "peak_offset": peak_offset,
        "rate_samples": max(len(tx_rates), len(rx_rates)),
    }


def _summarize_top_processes(series: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Aggregates non-idle resource-consuming processes consistently across samples.
    When a process name runs across multiple PIDs within a single sample (e.g. multiple
    `python.exe` workers), sums all PIDs per sample BEFORE computing average and peak so
    `cpu_avg <= cpu_peak` and `mem_avg <= mem_peak` always hold.
    """
    samples_with_procs = [s for s in series if s.get("processes")]
    if not samples_with_procs:
        return []

    agg: Dict[str, Dict[str, Any]] = {}
    for s in samples_with_procs:
        off = int(s["offset_seconds"])
        per_sample_groups: Dict[str, Dict[str, Any]] = {}
        for p in s["processes"]:
            if is_system_idle_process(p.get("pid"), p.get("name")):
                continue
            raw_name = p["name"]
            key = raw_name.lower()
            grp = per_sample_groups.get(key)
            if grp is None:
                grp = {
                    "display_name": raw_name,
                    "pids": set(),
                    "cpu_total": 0.0,
                    "mem_total": 0.0,
                    "single_pid_cpu_max": 0.0,
                }
                per_sample_groups[key] = grp
            grp["pids"].add(p["pid"])
            p_cpu = float(p["cpu"])
            p_mem = float(p["mem"])
            grp["cpu_total"] = min(100.0, grp["cpu_total"] + p_cpu)
            grp["mem_total"] = min(100.0, grp["mem_total"] + p_mem)
            if p_cpu > grp["single_pid_cpu_max"]:
                grp["single_pid_cpu_max"] = p_cpu

        for key, grp in per_sample_groups.items():
            entry = agg.get(key)
            if entry is None:
                entry = {
                    "name": grp["display_name"],
                    "pids": set(),
                    "appearances": 0,
                    "max_concurrent_pids": 0,
                    "cpu_sum": 0.0,
                    "cpu_peak": 0.0,
                    "cpu_peak_offset": off,
                    "single_pid_cpu_peak": 0.0,
                    "mem_sum": 0.0,
                    "mem_peak": 0.0,
                }
                agg[key] = entry
            entry["pids"].update(grp["pids"])
            entry["appearances"] += 1
            entry["max_concurrent_pids"] = max(
                entry["max_concurrent_pids"], len(grp["pids"])
            )
            entry["cpu_sum"] += grp["cpu_total"]
            entry["mem_sum"] += grp["mem_total"]
            if grp["cpu_total"] >= entry["cpu_peak"]:
                entry["cpu_peak"] = grp["cpu_total"]
                entry["cpu_peak_offset"] = off
            if grp["single_pid_cpu_max"] > entry["single_pid_cpu_peak"]:
                entry["single_pid_cpu_peak"] = grp["single_pid_cpu_max"]
            if grp["mem_total"] > entry["mem_peak"]:
                entry["mem_peak"] = grp["mem_total"]

    total_proc_samples = len(samples_with_procs)
    ranked = sorted(
        agg.values(),
        key=lambda e: (e["cpu_peak"], e["mem_peak"], e["appearances"]),
        reverse=True,
    )
    results: List[Dict[str, Any]] = []
    for e in ranked[:6]:
        cpu_peak = round(e["cpu_peak"], 1)
        cpu_avg = min(cpu_peak, round(e["cpu_sum"] / max(1, e["appearances"]), 1))
        mem_peak = round(e["mem_peak"], 1)
        mem_avg = min(mem_peak, round(e["mem_sum"] / max(1, e["appearances"]), 1))
        results.append(
            {
                "name": e["name"],
                "pids": sorted(e["pids"])[:6],
                "appearances": e["appearances"],
                "max_concurrent_pids": e["max_concurrent_pids"],
                "sample_ratio": round(e["appearances"] / max(1, total_proc_samples), 2),
                "cpu_avg": cpu_avg,
                "cpu_peak": cpu_peak,
                "single_pid_cpu_peak": round(e["single_pid_cpu_peak"], 1),
                "cpu_peak_offset": e["cpu_peak_offset"],
                "mem_avg": mem_avg,
                "mem_peak": mem_peak,
                "aggregation_scope": "per_sample_process_group_sum",
            }
        )
    return results


def build_deterministic_analysis(
    incident: Dict[str, Any],
    series: List[Dict[str, Any]],
    events: List[Dict[str, Any]],
    snapshot: Dict[str, Any],
    coverage: Dict[str, Any],
    timestamps: Dict[str, Any],
    idle_filtered_count: int = 0,
) -> Dict[str, Any]:
    """
    Deterministic forensic analysis engine separating:
    1. Confirmed & directly observed facts
    2. Chronological evidence correlations
    3. Suspected contributing factors (non-definitive)
    4. Explicit analysis limitations
    """
    verification = str(incident.get("verification_status") or "SUSPECTED").upper()
    classification = sanitize_text(incident.get("classification") or verification, max_len=64)
    incident_type = sanitize_text(incident.get("incident_type") or "UNKNOWN", max_len=64)
    det_ctx = (
        strip_sensitive_fields(snapshot.get("detection_context"))
        if isinstance(snapshot.get("detection_context"), dict)
        else {}
    )

    cpu_stat = _summarize_metric(series, "cpu_percent", CPU_WARN_THRESHOLD, CPU_CRITICAL_THRESHOLD)
    mem_stat = _summarize_metric(series, "memory_percent", MEM_WARN_THRESHOLD, MEM_CRITICAL_THRESHOLD)
    disk_stat = _summarize_metric(series, "disk_percent", DISK_WARN_THRESHOLD, DISK_CRITICAL_THRESHOLD)
    net_stat = _summarize_network(series)
    top_procs = _summarize_top_processes(series)

    confirmed_observations: List[Dict[str, Any]] = []
    evidence_correlations: List[Dict[str, Any]] = []
    suspected_factors: List[Dict[str, Any]] = []
    limitations: List[str] = [FORENSIC_DISCLAIMER]

    # --- 1. Confirmed & Directly Observed Facts ---
    missing_tail_s = timestamps.get("missing_tail_seconds") or 0
    if verification == "CONFIRMED":
        gap_s = det_ctx.get("observed_gap_seconds") or missing_tail_s or None
        detail = (
            f"Incident classified as CONFIRMED ({classification}) detected at {timestamps['detection_time_utc']}. "
            + (
                f"OS boot timestamp changed without a clean agent shutdown (observed downtime gap: {gap_s}s)."
                if gap_s is not None
                else "Host state transition confirmed without a clean agent shutdown."
            )
        )
        confirmed_observations.append(
            {
                "tier": "CONFIRMED",
                "category": "SYS.FAILURE",
                "offset_seconds": 0,
                "statement": detail,
            }
        )
    elif verification == "OBSERVED":
        confirmed_observations.append(
            {
                "tier": "OBSERVED",
                "category": sanitize_text(incident.get("category") or "APPLICATION", max_len=64),
                "offset_seconds": 0,
                "statement": (
                    f"Incident classified as OBSERVED ({classification}) at {timestamps['detection_time_utc']}. "
                    "Agent polling directly observed the watched process state change, "
                    "which does not prove whether termination was abnormal or intentional."
                ),
            }
        )
    else:
        confirmed_observations.append(
            {
                "tier": "SUSPECTED",
                "category": sanitize_text(incident.get("category") or "RESOURCE", max_len=64),
                "offset_seconds": 0,
                "statement": (
                    f"Incident classified as SUSPECTED ({classification}) detected at {timestamps['detection_time_utc']}. "
                    "Recorded telemetry crossed anomaly thresholds or experienced an ungraceful same-boot interruption; "
                    "no confirmed crash or reboot was proven."
                ),
            }
        )

    if missing_tail_s > 0 and timestamps.get("last_recorded_heartbeat_utc"):
        confirmed_observations.append(
            {
                "tier": "OBSERVED",
                "category": "TELEMETRY",
                "offset_seconds": -int(missing_tail_s),
                "statement": (
                    f"Last recorded telemetry heartbeat occurred at {timestamps['last_recorded_heartbeat_utc']} "
                    f"(T-{int(missing_tail_s)}s); interruption onset followed this sample, leaving a "
                    f"{int(missing_tail_s)}s missing telemetry interval before detection at {timestamps['detection_time_utc']}."
                ),
            }
        )

    confirmed_observations.append(
        {
            "tier": "OBSERVED",
            "category": "TELEMETRY",
            "offset_seconds": coverage["earliest_offset"],
            "statement": (
                f"Snapshot holds {coverage['recorded_samples']} real sample(s): "
                f"{coverage['detection_window_coverage_percent']}% of the detection-anchored "
                f"{coverage['configured_window_seconds']}s window is covered "
                f"({coverage['timeline_coverage_percent']}% of full {coverage['timeline_span_seconds']}s timeline; "
                f"status: {coverage['recording_status']})."
            ),
        }
    )

    if cpu_stat["available"]:
        confirmed_observations.append(
            {
                "tier": "OBSERVED",
                "category": "RESOURCE",
                "offset_seconds": cpu_stat["peak_offset"],
                "statement": (
                    f"Recorded CPU ranged from baseline {cpu_stat['baseline']}% to peak "
                    f"{cpu_stat['peak']}% at T{cpu_stat['peak_offset']}s ({cpu_stat['peak_timestamp_iso']}; avg {cpu_stat['avg']}%)."
                ),
            }
        )
    if mem_stat["available"]:
        confirmed_observations.append(
            {
                "tier": "OBSERVED",
                "category": "RESOURCE",
                "offset_seconds": mem_stat["peak_offset"],
                "statement": (
                    f"Recorded RAM ranged from baseline {mem_stat['baseline']}% to peak "
                    f"{mem_stat['peak']}% at T{mem_stat['peak_offset']}s ({mem_stat['peak_timestamp_iso']}; avg {mem_stat['avg']}%)."
                ),
            }
        )
    if disk_stat["available"] and (disk_stat["peak"] or 0) >= DISK_WARN_THRESHOLD:
        confirmed_observations.append(
            {
                "tier": "OBSERVED",
                "category": "RESOURCE",
                "offset_seconds": disk_stat["peak_offset"],
                "statement": (
                    f"Recorded Disk usage peaked at {disk_stat['peak']}% at T{disk_stat['peak_offset']}s "
                    f"(avg {disk_stat['avg']}%)."
                ),
            }
        )

    # --- 2. Evidence Correlations ---
    if cpu_stat["available"] and cpu_stat["warn_samples"] > 0:
        lead = abs(int(cpu_stat["peak_offset"] or 0))
        evidence_correlations.append(
            {
                "offset_seconds": cpu_stat["peak_offset"],
                "category": "RESOURCE",
                "severity": "CRITICAL" if cpu_stat["critical_samples"] > 0 else "WARN",
                "summary": (
                    f"CPU exceeded {CPU_WARN_THRESHOLD:.0f}% across {cpu_stat['warn_samples']} sample(s) "
                    f"(~{cpu_stat['warn_duration_seconds']}s), peaking {lead}s before incident detection."
                ),
            }
        )

    if mem_stat["available"] and (
        mem_stat["warn_samples"] > 0 or (mem_stat["delta_from_baseline"] or 0) >= 15.0
    ):
        evidence_correlations.append(
            {
                "offset_seconds": mem_stat["peak_offset"],
                "category": "RESOURCE",
                "severity": "CRITICAL" if mem_stat["critical_samples"] > 0 else "WARN",
                "summary": (
                    f"Memory shifted by {mem_stat['delta_from_baseline']:+.1f}% from baseline "
                    f"({mem_stat['baseline']}% -> {mem_stat['peak']}% peak at T{mem_stat['peak_offset']}s)."
                ),
            }
        )

    if disk_stat["available"] and disk_stat["warn_samples"] > 0:
        evidence_correlations.append(
            {
                "offset_seconds": disk_stat["peak_offset"],
                "category": "RESOURCE",
                "severity": "CRITICAL" if disk_stat["critical_samples"] > 0 else "WARN",
                "summary": (
                    f"Disk utilization remained >= {DISK_WARN_THRESHOLD:.0f}% across "
                    f"{disk_stat['warn_samples']} sample(s) (~{disk_stat['warn_duration_seconds']}s)."
                ),
            }
        )

    if top_procs:
        lead_proc = top_procs[0]
        if (
            not is_system_idle_process(None, lead_proc["name"])
            and (lead_proc["cpu_peak"] >= 35.0 or lead_proc["mem_peak"] >= 25.0)
        ):
            pid_note = (
                f" across up to {lead_proc['max_concurrent_pids']} concurrent PIDs"
                if lead_proc["max_concurrent_pids"] > 1
                else ""
            )
            evidence_correlations.append(
                {
                    "offset_seconds": lead_proc["cpu_peak_offset"],
                    "category": "APPLICATION",
                    "severity": "WARN" if lead_proc["cpu_peak"] >= 70.0 else "INFO",
                    "summary": (
                        f"Process `{lead_proc['name']}` appeared in {lead_proc['appearances']} captured "
                        f"process snapshot(s){pid_note} with combined peak CPU {lead_proc['cpu_peak']}% "
                        f"(avg {lead_proc['cpu_avg']}%) and peak RAM {lead_proc['mem_peak']}%."
                    ),
                }
            )

    non_info_events = [e for e in events if e["severity"] in ("WARN", "CRITICAL")]
    if non_info_events:
        first_warn = non_info_events[0]
        evidence_correlations.append(
            {
                "offset_seconds": first_warn["offset_seconds"],
                "category": first_warn["category"],
                "severity": first_warn["severity"],
                "summary": (
                    f"{len(non_info_events)} warning/critical timeline event(s) occurred in the window, "
                    f"beginning at T{first_warn['offset_seconds']}s ({first_warn['event_time']} UTC): {first_warn['message']}"
                ),
            }
        )

    # --- 3. Suspected Contributing Factors (strictly non-definitive) ---
    if cpu_stat["available"] and cpu_stat["warn_samples"] >= 2:
        proc_hint = ""
        if (
            top_procs
            and not is_system_idle_process(None, top_procs[0]["name"])
            and top_procs[0]["cpu_peak"] >= 30.0
        ):
            proc_hint = (
                f" Process `{top_procs[0]['name']}` was concurrently among the highest CPU consumers "
                f"(combined peak {top_procs[0]['cpu_peak']}%)."
            )
        suspected_factors.append(
            {
                "confidence": "SUSPECTED",
                "title": "Sustained CPU Saturation Near Incident Window",
                "rationale": (
                    f"CPU stayed at or above {CPU_WARN_THRESHOLD:.0f}% for ~{cpu_stat['warn_duration_seconds']}s "
                    f"(peak {cpu_stat['peak']}%).{proc_hint} Sustained compute contention may have degraded "
                    "responsiveness, though polling telemetry alone cannot confirm causal root cause."
                ),
                "supporting_offset": cpu_stat["peak_offset"],
            }
        )

    if mem_stat["available"] and (
        mem_stat["warn_samples"] >= 2 or (mem_stat["delta_from_baseline"] or 0) >= 15.0
    ):
        suspected_factors.append(
            {
                "confidence": "SUSPECTED",
                "title": "Elevated Memory Pressure or Rapid Allocation Growth",
                "rationale": (
                    f"RAM reached {mem_stat['peak']}% ({mem_stat['delta_from_baseline']:+.1f}% vs baseline). "
                    "Memory exhaustion or heavy paging could be a contributing factor; verify OS event/OOM logs "
                    "before attributing root cause."
                ),
                "supporting_offset": mem_stat["peak_offset"],
            }
        )

    if disk_stat["available"] and disk_stat["warn_samples"] >= 2:
        suspected_factors.append(
            {
                "confidence": "SUSPECTED",
                "title": "Storage Capacity / I/O Saturation",
                "rationale": (
                    f"Disk utilization reached {disk_stat['peak']}% during the window. "
                    "Low free disk space or write stalls can trigger application errors or system hangs."
                ),
                "supporting_offset": disk_stat["peak_offset"],
            }
        )

    trailing_gaps = [
        g
        for g in coverage["missing_intervals"]
        if g["kind"] in ("TRAILING_UNRECORDED", "INTERRUPTION_GAP")
    ]
    if trailing_gaps and verification in ("CONFIRMED", "SUSPECTED"):
        tg = trailing_gaps[-1]
        suspected_factors.append(
            {
                "confidence": "SUSPECTED",
                "title": "Abrupt Pre-Detection Telemetry Interruption",
                "rationale": (
                    f"Telemetry ceased at {tg.get('start_utc') or 'last heartbeat'} (T{tg['start_offset']}s), "
                    f"{tg['duration_seconds']}s before incident detection at {tg.get('end_utc') or timestamps['detection_time_utc']}. "
                    "An abrupt telemetry gap is consistent with system sleep/hibernation, sudden power loss, "
                    "kernel panic, system freeze, or forced agent termination, but requires OS/hardware logs to confirm."
                ),
                "supporting_offset": tg["start_offset"],
            }
        )

    if verification == "OBSERVED" or incident_type in ("PROCESS_TERMINATED", "PROCESS_RESTARTED"):
        suspected_factors.append(
            {
                "confidence": "SUSPECTED",
                "title": "Watched Process Lifecycle Interruption",
                "rationale": (
                    "The monitored process disappeared or respawned between polling ticks. "
                    "Possible explanations include an unhandled application exit, OS OOM kill, deployment restart, "
                    "or manual operator stop—exit code and application logs are required for confirmation."
                ),
                "supporting_offset": 0,
            }
        )

    if not suspected_factors:
        suspected_factors.append(
            {
                "confidence": "INSUFFICIENT_EVIDENCE",
                "title": "No Resource Anomaly Identified in Captured Telemetry",
                "rationale": (
                    "Recorded CPU, memory, and disk series did not cross sustained saturation thresholds "
                    "in the available samples. Contributing factors cannot be inferred without external OS or application logs."
                ),
                "supporting_offset": None,
            }
        )

    # --- 4. Explicit Analysis Limitations ---
    if coverage["recording_status"] == "UNAVAILABLE":
        limitations.append(
            "No pre-incident telemetry samples were attached to this cloud snapshot; "
            "resource trend and process analyses are unavailable."
        )
    elif not coverage["is_complete"]:
        limitations.append(
            f"Incomplete recording window: {coverage['detection_window_coverage_percent']}% of the detection-anchored "
            f"{coverage['configured_window_seconds']}s window is covered ({coverage['missing_seconds']}s unrecorded across "
            f"{len(coverage['missing_intervals'])} missing interval(s)). "
            "Missing samples are never fabricated or interpolated."
        )

    if idle_filtered_count > 0:
        limitations.append(
            "Windows System Idle Process (PID 0) pseudo-entries were excluded from process consumption "
            "rankings and correlations because they measure unused CPU capacity rather than workload."
        )

    if not coverage["available_metrics"]["processes"]:
        limitations.append(
            "Process-level CPU/RAM snapshots were not present in the stored telemetry series."
        )
    else:
        limitations.append(
            "Process visibility is limited to top periodic non-sensitive process summaries "
            "(PID, name, CPU%, RAM%, status); multi-PID names are summed per sample before computing averages and peaks."
        )

    if not coverage["available_metrics"]["network"]:
        limitations.append(
            "Network byte deltas were absent from the stored snapshot samples."
        )
    else:
        limitations.append(
            "Network throughput (KB/s) is calculated from per-sample byte deltas divided by actual elapsed time "
            "between adjacent samples; sample 0 and samples immediately following gaps have no derivable rate."
        )

    if verification != "CONFIRMED":
        limitations.append(
            f"Incident verification tier is {verification}; confirm with host OS Event Viewer / syslog / application crash dumps."
        )

    # Concise deterministic executive summary
    headline_parts: List[str] = [
        f"{verification} incident ({classification}) detected at {timestamps['detection_time_utc']}.",
    ]
    if missing_tail_s > 0 and timestamps.get("last_recorded_heartbeat_utc"):
        headline_parts.append(
            f"Last recorded heartbeat was {timestamps['last_recorded_heartbeat_utc']} "
            f"({int(missing_tail_s)}s missing telemetry interval before detection)."
        )
    headline_parts.append(
        f"{coverage['recorded_samples']} recorded sample(s) cover "
        f"{coverage['detection_window_coverage_percent']}% of the detection-anchored "
        f"{coverage['configured_window_seconds']}s window."
    )
    if cpu_stat["available"]:
        headline_parts.append(f"Peak CPU {cpu_stat['peak']}% (avg {cpu_stat['avg']}%).")
    if mem_stat["available"]:
        headline_parts.append(f"Peak RAM {mem_stat['peak']}% (avg {mem_stat['avg']}%).")

    return {
        "executive_summary": " ".join(headline_parts),
        "disclaimer": FORENSIC_DISCLAIMER,
        "resource_summary": {
            "cpu": cpu_stat,
            "memory": mem_stat,
            "disk": disk_stat,
            "network": net_stat,
        },
        "top_processes": top_procs,
        "idle_processes_excluded": idle_filtered_count,
        "confirmed_observations": confirmed_observations,
        "evidence_correlations": evidence_correlations,
        "suspected_contributing_factors": suspected_factors,
        "analysis_limitations": limitations,
    }


def _is_idle_map_node(node: Dict[str, Any]) -> bool:
    lbl = str(node.get("label") or "").strip().lower()
    detail = str(node.get("detail") or "").strip().lower()
    return (
        "system idle" in lbl
        or lbl in ("proc: idle", "idle", "pid 0")
        or "system idle process" in detail
    )


def build_interactive_relationship_map(
    incident: Dict[str, Any],
    snapshot: Dict[str, Any],
    events: List[Dict[str, Any]],
    analysis: Dict[str, Any],
    coverage: Dict[str, Any],
    timestamps: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Produces a sanitized, interactive event relationship graph aligned to the canonical
    detection-anchored timeline, excluding Windows System Idle Process (PID 0) nodes and
    explicitly surfacing recording gaps and non-idle top processes.
    """
    raw_map = snapshot.get("relationship_map") if isinstance(snapshot.get("relationship_map"), dict) else {}
    verification = str(incident.get("verification_status") or "SUSPECTED").upper()
    inc_severity = str(incident.get("severity") or "WARN").upper()
    if inc_severity not in ALLOWED_SEVERITIES:
        inc_severity = "WARN"

    raw_nodes = raw_map.get("nodes") if isinstance(raw_map.get("nodes"), list) else []
    raw_links = raw_map.get("links") if isinstance(raw_map.get("links"), list) else []
    anchor_shift = int(timestamps.get("anchor_shift_seconds") or 0)

    nodes: List[Dict[str, Any]] = []
    links: List[Dict[str, Any]] = []
    node_ids = set()

    if raw_nodes:
        for idx, n in enumerate(raw_nodes[:20]):
            if not isinstance(n, dict) or _is_idle_map_node(n):
                continue
            nid = sanitize_text(n.get("id") or f"n{idx + 1}", max_len=32) or f"n{idx + 1}"
            if nid in node_ids:
                continue
            node_ids.add(nid)
            sev = str(n.get("severity") or "INFO").upper()
            if sev not in ALLOWED_SEVERITIES:
                sev = "INFO"
            cat = sanitize_text(n.get("category") or "TELEMETRY", max_len=32)
            label = sanitize_text(n.get("label") or nid, max_len=40)
            is_end = nid == "n_end"
            tier = (
                verification
                if is_end
                else ("OBSERVED" if cat in ("TELEMETRY", "RESOURCE", "APPLICATION") else "SUSPECTED")
            )
            offset = 0 if is_end else _safe_int(n.get("offset_seconds"))
            if offset is not None and not is_end and anchor_shift > 5 and offset > -anchor_shift:
                offset = offset - anchor_shift
            if offset is None and not is_end:
                res = analysis.get("resource_summary") or {}
                lbl_upper = label.upper()
                if "CPU" in lbl_upper and res.get("cpu", {}).get("available"):
                    offset = res["cpu"]["peak_offset"]
                elif ("RAM" in lbl_upper or "MEM" in lbl_upper) and res.get("memory", {}).get("available"):
                    offset = res["memory"]["peak_offset"]
                elif "DISK" in lbl_upper and res.get("disk", {}).get("available"):
                    offset = res["disk"]["peak_offset"]
                elif "PROC" in lbl_upper and analysis.get("top_processes"):
                    offset = analysis["top_processes"][0]["cpu_peak_offset"]
            detail = sanitize_text(
                n.get("detail")
                or (
                    incident.get("summary")
                    if is_end
                    else f"Signal observed in category {cat} near incident window."
                ),
                max_len=300,
            )
            nodes.append(
                {
                    "id": nid,
                    "label": label,
                    "category": cat,
                    "severity": sev,
                    "evidence_tier": tier,
                    "offset_seconds": offset,
                    "detail": detail,
                }
            )
        for lk in raw_links[:40]:
            if not isinstance(lk, dict):
                continue
            src = sanitize_text(lk.get("source") or "", max_len=32)
            tgt = sanitize_text(lk.get("target") or "", max_len=32)
            if src in node_ids and tgt in node_ids and src != tgt:
                links.append(
                    {
                        "source": src,
                        "target": tgt,
                        "label": sanitize_text(lk.get("label") or "Observed correlation", max_len=48),
                    }
                )

    # Check if we still have non-terminal signal nodes (e.g. if the only stored signal was System Idle Process!)
    non_end_nodes = [n for n in nodes if n["id"] != "n_end"]
    if not non_end_nodes:
        nodes = []
        links = []
        node_ids = set()

    # Ensure interruption/missing-window node is represented if a blackout occurred
    has_gap_node = any("GAP" in n["label"].upper() or "MISSING" in n["label"].upper() for n in nodes)

    def _append_signal(
        nid: str,
        label: str,
        cat: str,
        sev: str,
        tier: str,
        offset: Optional[int],
        detail: str,
        edge_label: str,
    ) -> None:
        if nid in node_ids:
            return
        node_ids.add(nid)
        nodes.append(
            {
                "id": nid,
                "label": label[:32],
                "category": cat,
                "severity": sev,
                "evidence_tier": tier,
                "offset_seconds": offset,
                "detail": detail,
            }
        )
        links.append({"source": nid, "target": "n_end", "label": edge_label})

    if not nodes:
        res = analysis["resource_summary"]
        sig_idx = 1

        if res["cpu"]["available"] and (res["cpu"]["peak"] or 0) >= CPU_WARN_THRESHOLD:
            _append_signal(
                f"n{sig_idx}",
                f"CPU PEAK {res['cpu']['peak']}%",
                "RESOURCE",
                "CRITICAL" if res["cpu"]["critical_samples"] > 0 else "WARN",
                "OBSERVED",
                res["cpu"]["peak_offset"],
                f"CPU peaked at {res['cpu']['peak']}% (baseline {res['cpu']['baseline']}%).",
                "CPU pressure",
            )
            sig_idx += 1
        if res["memory"]["available"] and (res["memory"]["peak"] or 0) >= MEM_WARN_THRESHOLD:
            _append_signal(
                f"n{sig_idx}",
                f"RAM PEAK {res['memory']['peak']}%",
                "RESOURCE",
                "CRITICAL" if res["memory"]["critical_samples"] > 0 else "WARN",
                "OBSERVED",
                res["memory"]["peak_offset"],
                f"RAM peaked at {res['memory']['peak']}% (baseline {res['memory']['baseline']}%).",
                "Memory pressure",
            )
            sig_idx += 1
        if res["disk"]["available"] and (res["disk"]["peak"] or 0) >= DISK_WARN_THRESHOLD:
            _append_signal(
                f"n{sig_idx}",
                f"DISK PEAK {res['disk']['peak']}%",
                "RESOURCE",
                "CRITICAL" if res["disk"]["critical_samples"] > 0 else "WARN",
                "OBSERVED",
                res["disk"]["peak_offset"],
                f"Disk peaked at {res['disk']['peak']}%.",
                "Disk pressure",
            )
            sig_idx += 1
        if analysis["top_processes"]:
            tp = analysis["top_processes"][0]
            _append_signal(
                f"n{sig_idx}",
                f"PROC: {tp['name'][:16]}",
                "APPLICATION",
                "WARN" if tp["cpu_peak"] >= 50.0 else "INFO",
                "OBSERVED",
                tp["cpu_peak_offset"],
                f"Top non-idle process `{tp['name']}` (combined peak CPU {tp['cpu_peak']}%, avg {tp['cpu_avg']}%, RAM {tp['mem_peak']}%).",
                "Active near peak",
            )
            sig_idx += 1
        if not coverage["is_complete"]:
            first_gap = coverage["missing_intervals"][0] if coverage["missing_intervals"] else None
            gap_dur = first_gap["duration_seconds"] if first_gap else coverage["missing_seconds"]
            _append_signal(
                f"n{sig_idx}",
                f"GAP: {gap_dur}s MISSING",
                "TELEMETRY",
                "WARN",
                "OBSERVED",
                first_gap["start_offset"] if first_gap else None,
                first_gap["reason"] if first_gap else f"Incomplete recording ({coverage['detection_window_coverage_percent']}% covered).",
                "Recording blackout",
            )
            sig_idx += 1
            has_gap_node = True
        if not nodes:
            _append_signal(
                f"n{sig_idx}",
                f"SAMPLES: {coverage['recorded_samples']}",
                "TELEMETRY",
                "INFO",
                "OBSERVED",
                coverage["earliest_offset"],
                f"{coverage['recorded_samples']} pre-incident sample(s) recorded.",
                "Pre-incident record",
            )

        nodes.append(
            {
                "id": "n_end",
                "label": sanitize_text(
                    (incident.get("incident_type") or incident.get("classification") or "INCIDENT").replace("_", " "),
                    max_len=28,
                ),
                "category": sanitize_text(incident.get("category") or "SYS.FAILURE", max_len=32),
                "severity": inc_severity,
                "evidence_tier": verification,
                "offset_seconds": 0,
                "detail": sanitize_text(incident.get("summary") or incident.get("title") or "", max_len=300),
            }
        )
        node_ids.add("n_end")
    elif not has_gap_node and not coverage["is_complete"] and "n_end" in node_ids:
        # Attach explicit missing-telemetry blackout node onto legacy maps when interruption occurred
        tail_gaps = [
            g for g in coverage["missing_intervals"] if g["kind"] in ("INTERRUPTION_GAP", "TRAILING_UNRECORDED")
        ]
        if tail_gaps:
            tg = tail_gaps[-1]
            _append_signal(
                "n_gap",
                f"GAP: {tg['duration_seconds']}s MISSING",
                "TELEMETRY",
                "WARN",
                "OBSERVED",
                tg["start_offset"],
                tg["reason"],
                "Pre-detection gap",
            )

    return {
        "title": sanitize_text(
            raw_map.get("title") or "INTERACTIVE OBSERVED EVENT RELATIONSHIP MAP",
            max_len=120,
        ),
        "disclaimer": FORENSIC_DISCLAIMER,
        "nodes": nodes,
        "links": links,
    }


def sanitize_device_metadata(
    device: Optional[Dict[str, Any]], fallback_device_id: str = ""
) -> Dict[str, Any]:
    """Returns safe non-secret device metadata for investigation pages and forensic exports."""
    if not isinstance(device, dict):
        return {
            "id": sanitize_text(fallback_device_id, max_len=64),
            "label": "Unknown Device",
            "agent_device_id": "",
            "hostname_hash": "",
            "os_family": "unknown",
            "os_release": "unknown",
            "architecture": "unknown",
            "cpu_count": None,
            "status": "UNKNOWN",
            "last_seen_at": None,
            "created_at": None,
        }
    return {
        "id": sanitize_text(device.get("id") or fallback_device_id, max_len=64),
        "label": sanitize_text(device.get("label") or "Workstation", max_len=120),
        "agent_device_id": sanitize_text(device.get("agent_device_id") or "", max_len=128),
        "hostname_hash": sanitize_text(device.get("hostname_hash") or "", max_len=64),
        "os_family": sanitize_text(device.get("os_family") or "unknown", max_len=64),
        "os_release": sanitize_text(device.get("os_release") or "unknown", max_len=64),
        "architecture": sanitize_text(device.get("architecture") or "unknown", max_len=64),
        "cpu_count": _safe_int(device.get("cpu_count"), min_val=1),
        "status": sanitize_text(device.get("status") or "ACTIVE", max_len=32).upper(),
        "last_seen_at": device.get("last_seen_at"),
        "created_at": device.get("created_at"),
    }


def build_cloud_incident_reconstruction(
    incident: Dict[str, Any],
    events: Optional[List[Dict[str, Any]]] = None,
    snapshot: Optional[Dict[str, Any]] = None,
    device: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """
    Master Phase 4 reconstruction builder producing a single canonical forensic model
    shared verbatim by the Time Machine UI, charts, relationship map, JSON report, and PDF report.
    """
    if not isinstance(incident, dict) or is_simulated_incident_record(incident):
        return None

    snap = snapshot if isinstance(snapshot, dict) else {}
    det_ctx = (
        strip_sensitive_fields(snap.get("detection_context"))
        if isinstance(snap.get("detection_context"), dict)
        else {}
    )

    occurred_iso = incident.get("occurred_at") or ""
    detection_ts = parse_iso_utc(occurred_iso)
    if detection_ts is None:
        detection_ts = _safe_float(incident.get("timestamp")) or 0.0
    occurred_iso = _epoch_to_iso_utc_precise(detection_ts) if detection_ts > 0 else ""

    configured_window = max(30, min(3600, _safe_int(snap.get("window_seconds")) or 300))

    # Determine actual last recorded heartbeat from detection_context, sample timestamps,
    # or (as last-resort legacy fallback) observed_gap_seconds / summary gap on interruption incidents.
    raw_series = snap.get("telemetry_series") if isinstance(snap.get("telemetry_series"), list) else []
    raw_sample_stamps = [
        ts
        for item in raw_series
        if isinstance(item, dict)
        for ts in (_parse_any_timestamp(item.get("timestamp")),)
        if ts is not None
    ]
    ctx_hb_ts = _parse_any_timestamp(det_ctx.get("last_heartbeat"))
    latest_raw_sample_ts = max(raw_sample_stamps) if raw_sample_stamps else None

    last_heartbeat_ts: Optional[float] = None
    if ctx_hb_ts is not None and latest_raw_sample_ts is not None:
        last_heartbeat_ts = max(ctx_hb_ts, latest_raw_sample_ts)
    elif latest_raw_sample_ts is not None:
        last_heartbeat_ts = latest_raw_sample_ts
    elif ctx_hb_ts is not None:
        last_heartbeat_ts = ctx_hb_ts
    elif detection_ts > 0:
        inferred_gap = _safe_float(det_ctx.get("observed_gap_seconds"), min_val=0.0)
        if inferred_gap is None:
            m_gap = _SUMMARY_GAP_RE.search(str(incident.get("summary") or ""))
            if m_gap:
                inferred_gap = _safe_float(m_gap.group(1), min_val=0.0)
        if inferred_gap is not None and inferred_gap > 5.0:
            last_heartbeat_ts = detection_ts - inferred_gap

    verification = str(incident.get("verification_status") or "SUSPECTED").strip().upper()
    if verification not in ALLOWED_VERIFICATION_STATUSES:
        verification = "SUSPECTED"
    severity = str(incident.get("severity") or "WARN").strip().upper()
    if severity not in ALLOWED_SEVERITIES:
        severity = "WARN"

    clean_incident = {
        "id": sanitize_text(incident.get("id") or "", max_len=64),
        "device_id": sanitize_text(incident.get("device_id") or "", max_len=64),
        "local_incident_id": sanitize_text(incident.get("local_incident_id") or "", max_len=128),
        "occurred_at": occurred_iso,
        "received_at": incident.get("received_at"),
        "title": sanitize_text(incident.get("title") or "Cloud Incident", max_len=300),
        "severity": severity,
        "category": sanitize_text(incident.get("category") or "SYSTEM", max_len=64),
        "summary": sanitize_text(incident.get("summary") or "", max_len=2000),
        "verification_status": verification,
        "classification": sanitize_text(
            incident.get("classification") or verification, max_len=64
        ),
        "incident_type": sanitize_text(incident.get("incident_type") or "UNKNOWN", max_len=64),
    }

    series, idle_filtered_count = normalize_cloud_telemetry_series(
        raw_series,
        detection_ts=detection_ts,
        window_seconds=configured_window,
        last_heartbeat_ts=last_heartbeat_ts,
    )

    if series:
        effective_last_hb_ts = max(
            last_heartbeat_ts or series[-1]["timestamp"], series[-1]["timestamp"]
        )
    else:
        effective_last_hb_ts = last_heartbeat_ts

    anchor_shift_seconds = (
        max(0, int(round(detection_ts - effective_last_hb_ts)))
        if (detection_ts > 0 and effective_last_hb_ts is not None)
        else 0
    )

    has_interruption_context = bool(
        ctx_hb_ts is not None
        or det_ctx.get("observed_gap_seconds") is not None
        or clean_incident["incident_type"] in ("AGENT_INTERRUPTION", "UNEXPECTED_RESTART")
        or clean_incident["classification"] in ("SUSPECTED_INTERRUPTION", "CONFIRMED_UNEXPECTED_FAILURE")
    )

    coverage = analyze_recording_coverage(
        series=series,
        detection_ts=detection_ts,
        configured_window_seconds=configured_window,
        last_heartbeat_ts=effective_last_hb_ts,
        has_interruption_context=has_interruption_context,
    )

    tail_gaps = [
        g
        for g in coverage["missing_intervals"]
        if g["kind"] in ("INTERRUPTION_GAP", "TRAILING_UNRECORDED")
    ]
    missing_tail_seconds = tail_gaps[-1]["duration_seconds"] if tail_gaps else 0

    timestamps = {
        "detection_time_utc": occurred_iso,
        "last_recorded_heartbeat_utc": (
            epoch_to_iso_utc(effective_last_hb_ts) if effective_last_hb_ts is not None else None
        ),
        "interruption_onset_utc": (
            epoch_to_iso_utc(effective_last_hb_ts)
            if (effective_last_hb_ts is not None and missing_tail_seconds > 0)
            else None
        ),
        "interruption_onset_note": (
            f"Occurred after last recorded heartbeat ({epoch_to_iso_utc(effective_last_hb_ts)}) "
            f"and before detection ({occurred_iso})."
            if (effective_last_hb_ts is not None and missing_tail_seconds > 0)
            else None
        ),
        "earliest_sample_utc": series[0]["timestamp_iso"] if series else None,
        "latest_sample_utc": series[-1]["timestamp_iso"] if series else None,
        "anchor_shift_seconds": anchor_shift_seconds,
        "missing_tail_seconds": missing_tail_seconds,
    }

    norm_events = normalize_cloud_events(
        events or [],
        detection_ts=detection_ts,
        last_heartbeat_ts=effective_last_hb_ts,
        window_seconds=configured_window,
        incident_summary=clean_incident["summary"],
    )

    analysis = build_deterministic_analysis(
        incident=clean_incident,
        series=series,
        events=norm_events,
        snapshot=snap,
        coverage=coverage,
        timestamps=timestamps,
        idle_filtered_count=idle_filtered_count,
    )

    rel_map = build_interactive_relationship_map(
        incident=clean_incident,
        snapshot=snap,
        events=norm_events,
        analysis=analysis,
        coverage=coverage,
        timestamps=timestamps,
    )
    safe_device = sanitize_device_metadata(
        device, fallback_device_id=clean_incident["device_id"]
    )

    timeline_start_off = coverage["timeline_start_offset"]
    if norm_events:
        earliest_ev_off = min(int(e["offset_seconds"]) for e in norm_events)
        if earliest_ev_off < timeline_start_off:
            timeline_start_off = earliest_ev_off
            coverage["timeline_start_offset"] = timeline_start_off
            coverage["timeline_span_seconds"] = abs(timeline_start_off)
            coverage["window_seconds"] = abs(timeline_start_off)
    timeline_span = abs(timeline_start_off)

    if series and coverage["earliest_offset"] is not None and coverage["earliest_offset"] <= timeline_start_off:
        window_start_iso = series[0]["timestamp_iso"]
    else:
        window_start_iso = (
            epoch_to_iso_utc(detection_ts + timeline_start_off)
            if detection_ts > 0
            else ""
        )

    return {
        "engine_version": RECONSTRUCTION_ENGINE_VERSION,
        "incident": clean_incident,
        "device": safe_device,
        "timestamps": timestamps,
        "window": {
            "window_seconds": timeline_span,
            "configured_window_seconds": configured_window,
            "timeline_start_offset": timeline_start_off,
            "start_offset": timeline_start_off,
            "end_offset": 0,
            "anchor_iso": occurred_iso,
            "window_start_iso": window_start_iso,
            "detection_window_start_iso": (
                epoch_to_iso_utc(detection_ts - configured_window)
                if detection_ts > 0
                else ""
            ),
        },
        "snapshot_meta": {
            "has_snapshot": bool(snap),
            "stored_sample_count": _safe_int(snap.get("sample_count"), min_val=0) or 0,
            "cpu_peak": analysis["resource_summary"]["cpu"]["peak"]
            if analysis["resource_summary"]["cpu"]["available"]
            else _safe_float(snap.get("cpu_peak"), 0.0, 100.0),
            "memory_peak": analysis["resource_summary"]["memory"]["peak"]
            if analysis["resource_summary"]["memory"]["available"]
            else _safe_float(snap.get("memory_peak"), 0.0, 100.0),
            "disk_peak": analysis["resource_summary"]["disk"]["peak"]
            if analysis["resource_summary"]["disk"]["available"]
            else _safe_float(snap.get("disk_peak"), 0.0, 100.0),
            "duration_seconds": coverage["pre_interruption_span_seconds"],
            "detection_context": det_ctx,
        },
        "coverage": coverage,
        "telemetry_series": series,
        "timeline": norm_events,
        "analysis": analysis,
        "relationship_map": rel_map,
    }
