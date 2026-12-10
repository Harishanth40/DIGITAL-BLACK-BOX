import time
from typing import Any, Dict, List, Optional

import database


def _normalize_telemetry_series(
    raw_history: List[Dict[str, Any]], anchor_ts: float
) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for item in raw_history:
        if not isinstance(item, dict):
            continue
        raw_offset = item.get("offset_seconds")
        raw_ts = item.get("timestamp")

        if raw_ts is not None:
            sample_ts = float(raw_ts)
        elif raw_offset is not None:
            sample_ts = float(anchor_ts) + float(raw_offset)
        else:
            sample_ts = float(anchor_ts)

        if raw_offset is not None:
            offset_sec = int(round(float(raw_offset)))
        else:
            offset_sec = int(round(sample_ts - float(anchor_ts)))

        # Consistent HH:MM:SS clock formatting derived from sample timestamp
        formatted_clock = database.format_clock_timestamp(sample_ts)

        procs = item.get("processes")
        if not isinstance(procs, list):
            procs = []

        normalized.append(
            {
                "timestamp": sample_ts,
                "offset_seconds": offset_sec,
                "formatted_time": formatted_clock,
                "cpu_percent": round(float(item.get("cpu_percent", 0.0)), 1),
                "memory_percent": round(float(item.get("memory_percent", 0.0)), 1),
                "disk_percent": round(float(item.get("disk_percent", 0.0)), 1),
                "net_sent": int(item.get("net_sent", 0) or 0),
                "net_recv": int(item.get("net_recv", 0) or 0),
                "processes": procs,
            }
        )

    normalized.sort(key=lambda s: (s["offset_seconds"], s["timestamp"]))
    return normalized


def _normalize_timeline(
    raw_timeline: List[Dict[str, Any]], anchor_ts: float
) -> List[Dict[str, Any]]:
    normalized: List[Dict[str, Any]] = []
    for item in raw_timeline:
        if not isinstance(item, dict):
            continue
        offset = int(round(float(item.get("offset", 0) or 0)))
        ts_str = str(item.get("timestamp") or "").strip()
        # Normalize full YYYY-MM-DD HH:MM:SS timestamps to consistent HH:MM:SS clock strings
        if not ts_str:
            ts_str = database.format_clock_timestamp(anchor_ts + offset)
        elif len(ts_str) >= 19 and " " in ts_str:
            ts_str = ts_str.split(" ")[-1][:8]

        normalized.append(
            {
                "timestamp": ts_str,
                "offset": offset,
                "category": str(item.get("category") or "SYSTEM"),
                "event": str(item.get("event") or ""),
                "severity": str(item.get("severity") or "INFO").upper(),
            }
        )

    normalized.sort(key=lambda ev: ev["offset"])
    return normalized


def _normalize_relationship_map(raw_map: Any) -> Dict[str, Any]:
    if not isinstance(raw_map, dict):
        raw_map = {}
    nodes = raw_map.get("nodes")
    links = raw_map.get("links")
    return {
        "title": str(raw_map.get("title") or "OBSERVED EVENT RELATIONSHIP GRAPH"),
        "disclaimer": str(
            raw_map.get("disclaimer")
            or "Events observed near failure window. Does not establish definitive root cause."
        ),
        "nodes": nodes if isinstance(nodes, list) else [],
        "links": links if isinstance(links, list) else [],
    }


def analyze_incident_reconstruction(
    incident_id: str, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    incident = database.get_incident_by_id(incident_id, db_path=db_path)
    if not incident:
        return None

    snapshot = incident.get("metrics_snapshot") or {}
    anchor_ts = float(
        snapshot.get("snapshot_end_timestamp") or incident["timestamp"]
    )

    raw_history = snapshot.get("history") if isinstance(snapshot, dict) else []
    if not isinstance(raw_history, list):
        raw_history = []

    if not raw_history and not incident.get("is_simulated"):
        # Fallback for real incidents: fetch persisted rolling telemetry window around anchor timestamp
        window = int(snapshot.get("window_seconds") or 300)
        rows = database.get_metrics_window(
            start_ts=anchor_ts - window,
            end_ts=anchor_ts + 5,
            device_id=incident.get("device_id") or None,
            db_path=db_path,
        )
        raw_history = rows

    history = _normalize_telemetry_series(raw_history, anchor_ts=anchor_ts)
    timeline = _normalize_timeline(incident.get("timeline") or [], anchor_ts=anchor_ts)
    rel_map = _normalize_relationship_map(incident.get("relationship_map"))

    min_time = history[0]["timestamp"] if history else anchor_ts - 300.0
    max_time = history[-1]["timestamp"] if history else anchor_ts

    return {
        "incident": incident,
        "time_range": {
            "min_timestamp": min_time,
            "max_timestamp": max_time,
            "anchor_timestamp": anchor_ts,
            "duration_seconds": max(0, round(max_time - min_time)),
        },
        "telemetry_series": history,
        "timeline": timeline,
        "relationship_map": rel_map,
    }


def generate_forensic_report(
    incident_id: str, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    reconstruction = analyze_incident_reconstruction(incident_id, db_path=db_path)
    if not reconstruction:
        return None

    incident = reconstruction["incident"]
    history = reconstruction["telemetry_series"]

    cpus = [h["cpu_percent"] for h in history] if history else [0.0]
    mems = [h["memory_percent"] for h in history] if history else [0.0]
    disks = [h.get("disk_percent", 0.0) for h in history] if history else [0.0]
    nets = (
        [h.get("net_sent", 0) + h.get("net_recv", 0) for h in history]
        if history
        else [0]
    )

    stats = {
        "cpu_avg": round(sum(cpus) / len(cpus), 1),
        "cpu_max": round(max(cpus), 1),
        "mem_avg": round(sum(mems) / len(mems), 1),
        "mem_max": round(max(mems), 1),
        "disk_max": round(max(disks), 1),
        "net_total_kb": round(sum(nets) / 1024, 1),
        "samples_recorded": len(history),
    }

    device_id = incident.get("device_id") or ""
    if not device_id:
        primary_device = database.get_primary_device(db_path=db_path)
        device_id = (
            primary_device["device_id"] if primary_device else "UNREGISTERED-LOCAL"
        )

    is_simulated = bool(incident.get("is_simulated", False))
    verification_status = incident.get(
        "verification_status", "SIMULATED" if is_simulated else "SUSPECTED"
    )
    classification = incident.get("classification", verification_status)

    safe_id = incident_id.replace("#", "").replace("/", "-")
    now_ts = time.time()
    report_id = f"RPT-{safe_id}-{int(now_ts)}"
    generated_at = database.format_full_timestamp(now_ts)
    failure_time = incident.get("formatted_time") or database.format_full_timestamp(
        incident["timestamp"]
    )

    report_payload = {
        "report_id": report_id,
        "generated_at": generated_at,
        "black_box_id": device_id,
        "device_id": device_id,
        "incident_id": incident["id"],
        "incident_title": incident["title"],
        "incident_type": incident.get("incident_type", "UNKNOWN"),
        "origin": "SIMULATED" if is_simulated else "REAL",
        "is_simulated": is_simulated,
        "verification_status": verification_status,
        "classification": classification,
        "failure_time": failure_time,
        "system_status": "SIMULATION AUDIT" if is_simulated else "INVESTIGATION COMPLETE",
        "event_count": len(reconstruction["timeline"]),
        "telemetry_stats": stats,
        "reconstruction_timeline": reconstruction["timeline"],
        "relationship_map": reconstruction["relationship_map"],
        "disclaimer": (
            "SIMULATED INCIDENT REPORT — Generated for demonstration purposes only; isolated from real host telemetry."
            if is_simulated
            else "This report contains recorded system events. It does not establish definitive root cause."
        ),
    }

    database.save_report(
        report_id=report_id,
        incident_id=incident_id,
        generated_at=generated_at,
        report_data=report_payload,
        device_id=device_id,
        is_simulated=is_simulated,
        db_path=db_path,
    )
    return report_payload
