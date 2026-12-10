"""
Phase 3 Multi-Device Cloud Dashboard Analytics, Status Classification, & Downsampling.

Strictly operates on real recorded cloud telemetry and device state.
Never fabricates production metrics when telemetry is missing or stale.
"""

from datetime import datetime, timezone
import time
from typing import Any, Dict, List, Optional

# Connectivity freshness thresholds (cloud upload cadence is ~60s)
ONLINE_THRESHOLD_SECONDS = 180.0      # <= 3 minutes since last telemetry/heartbeat
DEGRADED_THRESHOLD_SECONDS = 600.0    # 3 to 10 minutes -> delayed / degraded
FRESH_TELEMETRY_SECONDS = 180.0       # <= 3 minutes -> FRESH, older -> HISTORICAL

# Rough conservative row-size estimates for Free-tier storage transparency (bytes)
_EST_BYTES_PER_BATCH = 260
_EST_BYTES_PER_INCIDENT = 900
_EST_BYTES_PER_SNAPSHOT = 38_000  # 5-min telemetry_series JSONB + relationship_map
_EST_BYTES_PER_DEVICE = 512
FREE_TIER_DB_BYTES = 500 * 1024 * 1024  # 500 MiB Supabase Free database quota


def parse_iso_utc(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def epoch_to_iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def classify_device_status(
    device: Dict[str, Any],
    latest_batch: Optional[Dict[str, Any]] = None,
    now_ts: Optional[float] = None,
    online_threshold: float = ONLINE_THRESHOLD_SECONDS,
    degraded_threshold: float = DEGRADED_THRESHOLD_SECONDS,
) -> Dict[str, Any]:
    """
    Clearly distinguishes device registration status (`ACTIVE` vs `REVOKED`)
    from live connectivity status (`ONLINE`, `DEGRADED`, `OFFLINE`, `NEVER_SEEN`, `REVOKED`).
    """
    now = float(now_ts) if now_ts is not None else time.time()
    registration_status = str(device.get("status") or "ACTIVE").upper()
    last_seen_iso = device.get("last_seen_at")
    last_seen_ts = parse_iso_utc(last_seen_iso)

    batch_end_iso = latest_batch.get("window_end") if latest_batch else None
    batch_end_ts = parse_iso_utc(batch_end_iso)

    effective_ts: Optional[float] = None
    effective_iso: Optional[str] = None
    if last_seen_ts is not None and batch_end_ts is not None:
        if batch_end_ts >= last_seen_ts:
            effective_ts, effective_iso = batch_end_ts, batch_end_iso
        else:
            effective_ts, effective_iso = last_seen_ts, last_seen_iso
    elif last_seen_ts is not None:
        effective_ts, effective_iso = last_seen_ts, last_seen_iso
    elif batch_end_ts is not None:
        effective_ts, effective_iso = batch_end_ts, batch_end_iso

    age_seconds: Optional[float] = None
    if effective_ts is not None:
        age_seconds = max(0.0, round(now - effective_ts, 1))

    if registration_status == "REVOKED":
        connectivity_status = "REVOKED"
    elif effective_ts is None:
        connectivity_status = "NEVER_SEEN"
    elif age_seconds is not None and age_seconds <= online_threshold:
        connectivity_status = "ONLINE"
    elif age_seconds is not None and age_seconds <= degraded_threshold:
        connectivity_status = "DEGRADED"
    else:
        connectivity_status = "OFFLINE"

    if latest_batch is None or batch_end_ts is None:
        telemetry_freshness = "UNAVAILABLE"
    elif (now - batch_end_ts) <= FRESH_TELEMETRY_SECONDS:
        telemetry_freshness = "FRESH"
    else:
        telemetry_freshness = "HISTORICAL"

    enriched = dict(device)
    enriched["registration_status"] = registration_status
    enriched["connectivity_status"] = connectivity_status
    enriched["effective_last_seen_at"] = effective_iso
    enriched["last_seen_age_seconds"] = age_seconds
    enriched["telemetry_freshness"] = telemetry_freshness
    if latest_batch:
        enriched["latest_telemetry"] = {
            "window_start": latest_batch.get("window_start"),
            "window_end": latest_batch.get("window_end"),
            "sample_count": int(latest_batch.get("sample_count") or 0),
            "cpu_avg": float(latest_batch.get("cpu_avg") or 0.0),
            "cpu_max": float(latest_batch.get("cpu_max") or 0.0),
            "memory_avg": float(latest_batch.get("memory_avg") or 0.0),
            "memory_max": float(latest_batch.get("memory_max") or 0.0),
            "disk_avg": float(latest_batch.get("disk_avg") or 0.0),
            "disk_max": float(latest_batch.get("disk_max") or 0.0),
            "net_sent_bytes": int(latest_batch.get("net_sent_bytes") or 0),
            "net_recv_bytes": int(latest_batch.get("net_recv_bytes") or 0),
        }
    else:
        enriched["latest_telemetry"] = None
    return enriched


def classify_telemetry_freshness(
    batches: List[Dict[str, Any]],
    now_ts: Optional[float] = None,
    fresh_threshold: float = FRESH_TELEMETRY_SECONDS,
) -> Dict[str, Any]:
    now = float(now_ts) if now_ts is not None else time.time()
    if not batches:
        return {
            "status": "UNAVAILABLE",
            "latest_window_end": None,
            "age_seconds": None,
        }

    latest_ts: Optional[float] = None
    latest_iso: Optional[str] = None
    for b in batches:
        ts = parse_iso_utc(b.get("window_end"))
        if ts is not None and (latest_ts is None or ts > latest_ts):
            latest_ts = ts
            latest_iso = b.get("window_end")

    if latest_ts is None:
        return {
            "status": "UNAVAILABLE",
            "latest_window_end": None,
            "age_seconds": None,
        }

    age = max(0.0, round(now - latest_ts, 1))
    return {
        "status": "FRESH" if age <= fresh_threshold else "HISTORICAL",
        "latest_window_end": latest_iso,
        "age_seconds": age,
    }


def resolve_time_range(
    range_key: str,
    retention_days: int = 14,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    now = float(now_ts) if now_ts is not None else time.time()
    key = (range_key or "1h").strip().lower()
    safe_retention = max(1, min(90, int(retention_days or 14)))

    if key == "1h":
        span_seconds = 3600
        bucket_seconds = 60
        label = "Last 1 Hour"
        query_limit = 120
    elif key == "24h":
        span_seconds = 24 * 3600
        bucket_seconds = 600  # 10-min chart buckets (<=144 pts)
        label = "Last 24 Hours"
        query_limit = 600
    elif key == "7d":
        span_seconds = 7 * 24 * 3600
        bucket_seconds = 3600  # 1-hour chart buckets (<=168 pts)
        label = "Last 7 Days"
        query_limit = 800
    elif key == "retention":
        span_seconds = safe_retention * 24 * 3600
        bucket_seconds = max(3600, int((span_seconds // 160 // 60) * 60))
        label = f"Retention Window ({safe_retention}d)"
        query_limit = 1000
    else:
        key = "1h"
        span_seconds = 3600
        bucket_seconds = 60
        label = "Last 1 Hour"
        query_limit = 120

    since_ts = now - span_seconds
    return {
        "range_key": key,
        "label": label,
        "span_seconds": span_seconds,
        "bucket_seconds": bucket_seconds,
        "since_ts": since_ts,
        "since_iso": epoch_to_iso_utc(since_ts),
        "query_limit": query_limit,
    }


def downsample_telemetry_for_charts(
    batches: List[Dict[str, Any]], bucket_seconds: int = 60
) -> List[Dict[str, Any]]:
    """
    Produces chronological chart points from real telemetry batches.
    - When `bucket_seconds <= 60` and batches are already <= 180 points, returns real batches directly.
    - For wider ranges (24h, 7d, retention), computes sample-weighted averages and exact peaks/bytes
      per bucket without fabricating points across offline gaps.
    """
    if not batches:
        return []

    parsed: List[tuple] = []
    for b in batches:
        end_ts = parse_iso_utc(b.get("window_end"))
        if end_ts is None:
            continue
        start_ts = parse_iso_utc(b.get("window_start")) or (end_ts - 60.0)
        parsed.append((end_ts, start_ts, b))

    parsed.sort(key=lambda pair: pair[0])
    if not parsed:
        return []

    if bucket_seconds <= 60 and len(parsed) <= 180:
        out: List[Dict[str, Any]] = []
        for end_ts, start_ts, b in parsed:
            dur = max(1.0, end_ts - start_ts)
            sent = int(b.get("net_sent_bytes") or 0)
            recv = int(b.get("net_recv_bytes") or 0)
            out.append(
                {
                    "timestamp": b.get("window_end"),
                    "window_start": b.get("window_start"),
                    "window_end": b.get("window_end"),
                    "sample_count": int(b.get("sample_count") or 0),
                    "batch_count": 1,
                    "cpu_avg": round(float(b.get("cpu_avg") or 0.0), 1),
                    "cpu_max": round(float(b.get("cpu_max") or 0.0), 1),
                    "memory_avg": round(float(b.get("memory_avg") or 0.0), 1),
                    "memory_max": round(float(b.get("memory_max") or 0.0), 1),
                    "disk_avg": round(float(b.get("disk_avg") or 0.0), 1),
                    "disk_max": round(float(b.get("disk_max") or 0.0), 1),
                    "net_sent_bytes": sent,
                    "net_recv_bytes": recv,
                    "net_sent_kbps": round((sent / dur) / 1024.0, 2),
                    "net_recv_kbps": round((recv / dur) / 1024.0, 2),
                }
            )
        return out

    buckets: Dict[int, Dict[str, Any]] = {}
    step = max(60, int(bucket_seconds))
    for end_ts, start_ts, b in parsed:
        b_key = int(end_ts // step) * step
        samples = max(1, int(b.get("sample_count") or 1))
        dur = max(1.0, end_ts - start_ts)
        entry = buckets.get(b_key)
        if entry is None:
            entry = {
                "start_ts": b_key,
                "end_ts": b_key + step,
                "samples": 0,
                "batches": 0,
                "duration": 0.0,
                "cpu_w": 0.0,
                "cpu_max": 0.0,
                "mem_w": 0.0,
                "mem_max": 0.0,
                "disk_w": 0.0,
                "disk_max": 0.0,
                "net_sent": 0,
                "net_recv": 0,
            }
            buckets[b_key] = entry
        entry["samples"] += samples
        entry["batches"] += 1
        entry["duration"] += dur
        entry["cpu_w"] += float(b.get("cpu_avg") or 0.0) * samples
        entry["cpu_max"] = max(entry["cpu_max"], float(b.get("cpu_max") or 0.0))
        entry["mem_w"] += float(b.get("memory_avg") or 0.0) * samples
        entry["mem_max"] = max(entry["mem_max"], float(b.get("memory_max") or 0.0))
        entry["disk_w"] += float(b.get("disk_avg") or 0.0) * samples
        entry["disk_max"] = max(entry["disk_max"], float(b.get("disk_max") or 0.0))
        entry["net_sent"] += int(b.get("net_sent_bytes") or 0)
        entry["net_recv"] += int(b.get("net_recv_bytes") or 0)

    points: List[Dict[str, Any]] = []
    for b_key in sorted(buckets):
        e = buckets[b_key]
        n = max(1, e["samples"])
        dur = max(1.0, e["duration"])
        end_iso = epoch_to_iso_utc(e["end_ts"])
        points.append(
            {
                "timestamp": end_iso,
                "window_start": epoch_to_iso_utc(e["start_ts"]),
                "window_end": end_iso,
                "sample_count": e["samples"],
                "batch_count": e["batches"],
                "cpu_avg": round(e["cpu_w"] / n, 1),
                "cpu_max": round(e["cpu_max"], 1),
                "memory_avg": round(e["mem_w"] / n, 1),
                "memory_max": round(e["mem_max"], 1),
                "disk_avg": round(e["disk_w"] / n, 1),
                "disk_max": round(e["disk_max"], 1),
                "net_sent_bytes": e["net_sent"],
                "net_recv_bytes": e["net_recv"],
                "net_sent_kbps": round((e["net_sent"] / dur) / 1024.0, 2),
                "net_recv_kbps": round((e["net_recv"] / dur) / 1024.0, 2),
            }
        )
    return points


def build_fleet_overview(
    devices: List[Dict[str, Any]],
    recent_batches: List[Dict[str, Any]],
    recent_incidents: List[Dict[str, Any]],
    total_incidents_count: Optional[int] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Aggregates real multi-device fleet state for Fleet Overview without fabricating metrics.
    """
    now = float(now_ts) if now_ts is not None else time.time()

    # Map each device_id -> its most recent telemetry batch
    latest_by_device: Dict[str, Dict[str, Any]] = {}
    for b in recent_batches:
        dev_id = str(b.get("device_id") or "")
        if not dev_id:
            continue
        cur = latest_by_device.get(dev_id)
        if cur is None:
            latest_by_device[dev_id] = b
        else:
            b_ts = parse_iso_utc(b.get("window_end")) or 0.0
            c_ts = parse_iso_utc(cur.get("window_end")) or 0.0
            if b_ts > c_ts:
                latest_by_device[dev_id] = b

    enriched_devices = [
        classify_device_status(d, latest_batch=latest_by_device.get(str(d.get("id") or "")), now_ts=now)
        for d in devices
    ]

    reg_counts = {"total": len(enriched_devices), "active": 0, "revoked": 0}
    conn_counts = {
        "online": 0,
        "degraded": 0,
        "offline": 0,
        "never_seen": 0,
        "revoked": 0,
    }
    device_labels: Dict[str, str] = {}

    for d in enriched_devices:
        device_labels[str(d.get("id") or "")] = str(d.get("label") or "Workstation")
        if d["registration_status"] == "REVOKED":
            reg_counts["revoked"] += 1
        else:
            reg_counts["active"] += 1

        c_key = d["connectivity_status"].lower()
        if c_key in conn_counts:
            conn_counts[c_key] += 1

    # Fleet-wide resource summary from active devices with real telemetry (prefer fresh, else historical)
    fresh_samples = [
        d["latest_telemetry"]
        for d in enriched_devices
        if d["registration_status"] == "ACTIVE"
        and d["telemetry_freshness"] == "FRESH"
        and d["latest_telemetry"] is not None
    ]
    historical_samples = [
        d["latest_telemetry"]
        for d in enriched_devices
        if d["registration_status"] == "ACTIVE"
        and d["latest_telemetry"] is not None
    ]

    source_samples = fresh_samples if fresh_samples else historical_samples
    if fresh_samples:
        fleet_telemetry_status = "FRESH"
    elif historical_samples:
        fleet_telemetry_status = "HISTORICAL"
    else:
        fleet_telemetry_status = "UNAVAILABLE"

    if source_samples:
        n = len(source_samples)
        fleet_metrics: Dict[str, Any] = {
            "available": True,
            "freshness": fleet_telemetry_status,
            "reporting_devices": n,
            "cpu_avg": round(sum(s["cpu_avg"] for s in source_samples) / n, 1),
            "cpu_max": round(max(s["cpu_max"] for s in source_samples), 1),
            "memory_avg": round(sum(s["memory_avg"] for s in source_samples) / n, 1),
            "memory_max": round(max(s["memory_max"] for s in source_samples), 1),
            "disk_avg": round(sum(s["disk_avg"] for s in source_samples) / n, 1),
            "disk_max": round(max(s["disk_max"] for s in source_samples), 1),
            "net_sent_bytes": sum(s["net_sent_bytes"] for s in source_samples),
            "net_recv_bytes": sum(s["net_recv_bytes"] for s in source_samples),
            "total_samples": sum(s["sample_count"] for s in source_samples),
        }
    else:
        fleet_metrics = {
            "available": False,
            "freshness": "UNAVAILABLE",
            "reporting_devices": 0,
            "cpu_avg": None,
            "cpu_max": None,
            "memory_avg": None,
            "memory_max": None,
            "disk_avg": None,
            "disk_max": None,
            "net_sent_bytes": 0,
            "net_recv_bytes": 0,
            "total_samples": 0,
        }

    # Incident severity & verification distributions
    by_severity = {"CRITICAL": 0, "WARN": 0, "INFO": 0}
    by_verification = {"CONFIRMED": 0, "OBSERVED": 0, "SUSPECTED": 0}
    enriched_incidents: List[Dict[str, Any]] = []

    for inc in recent_incidents:
        sev = str(inc.get("severity") or "WARN").upper()
        ver = str(inc.get("verification_status") or "SUSPECTED").upper()
        if sev in by_severity:
            by_severity[sev] += 1
        if ver in by_verification:
            by_verification[ver] += 1
        item = dict(inc)
        item["device_label"] = device_labels.get(
            str(inc.get("device_id") or ""), "Unknown Device"
        )
        enriched_incidents.append(item)

    return {
        "generated_at": epoch_to_iso_utc(now),
        "registration_counts": reg_counts,
        "connectivity_counts": {
            "online": conn_counts["online"],
            "degraded": conn_counts["degraded"],
            "offline": conn_counts["offline"] + conn_counts["never_seen"],
            "offline_stale": conn_counts["offline"],
            "never_seen": conn_counts["never_seen"],
            "revoked": conn_counts["revoked"],
        },
        "fleet_metrics": fleet_metrics,
        "incident_summary": {
            "total_count": (
                int(total_incidents_count)
                if total_incidents_count is not None
                else len(enriched_incidents)
            ),
            "recent_count": len(enriched_incidents),
            "by_severity": by_severity,
            "by_verification": by_verification,
        },
        "devices": enriched_devices,
        "recent_incidents": enriched_incidents[:10],
    }


def estimate_storage_overview(
    row_counts: Dict[str, int],
    profile: Optional[Dict[str, Any]] = None,
    default_retention_days: int = 14,
) -> Dict[str, Any]:
    batches = int(row_counts.get("telemetry_batches", 0))
    incidents = int(row_counts.get("incidents", 0))
    snapshots = int(row_counts.get("incident_snapshots", 0))
    devices = int(row_counts.get("devices", 0))

    estimated_bytes = (
        batches * _EST_BYTES_PER_BATCH
        + incidents * _EST_BYTES_PER_INCIDENT
        + snapshots * _EST_BYTES_PER_SNAPSHOT
        + devices * _EST_BYTES_PER_DEVICE
    )
    pct_of_free_tier = round((estimated_bytes / FREE_TIER_DB_BYTES) * 100.0, 4)

    prof = profile or {}
    return {
        "row_counts": {
            "devices": devices,
            "telemetry_batches": batches,
            "incidents": incidents,
            "incident_snapshots": snapshots,
        },
        "estimated_bytes": estimated_bytes,
        "estimated_mb": round(estimated_bytes / (1024 * 1024), 3),
        "free_tier_limit_mb": 500,
        "free_tier_usage_percent": pct_of_free_tier,
        "retention_days": int(prof.get("retention_days") or default_retention_days),
        "incident_retention_days": int(prof.get("incident_retention_days") or 90),
        "max_incidents_per_device": int(prof.get("max_incidents_per_device") or 250),
    }
