import json
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional

DB_PATH = os.environ.get(
    "BLACKBOX_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "blackbox.db"),
)

DEFAULT_BUFFER_WINDOW_SECONDS = 300


def get_db_path(db_path: Optional[str] = None) -> str:
    return db_path or DB_PATH


def get_db(db_path: Optional[str] = None) -> sqlite3.Connection:
    target_path = get_db_path(db_path)
    parent = os.path.dirname(os.path.abspath(target_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(target_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=15000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def _ensure_columns(
    cursor: sqlite3.Cursor, table: str, expected_columns: Dict[str, str]
) -> None:
    cursor.execute(f"PRAGMA table_info({table})")
    existing = {row["name"] for row in cursor.fetchall()}
    for col_name, col_def in expected_columns.items():
        if col_name not in existing:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_def}")


def init_db(db_path: Optional[str] = None) -> None:
    conn = get_db(db_path)
    cursor = conn.cursor()

    # Persistent device registry (safe hardware/OS metadata only, no PII)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            hostname_hash TEXT NOT NULL,
            os_family TEXT NOT NULL,
            os_release TEXT NOT NULL,
            architecture TEXT NOT NULL,
            cpu_count INTEGER NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL
        )
        """
    )

    # Standalone agent heartbeat & restart-detection state
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_state (
            device_id TEXT PRIMARY KEY,
            agent_version TEXT NOT NULL,
            boot_time REAL NOT NULL,
            started_at REAL NOT NULL,
            last_heartbeat REAL NOT NULL,
            sampling_interval REAL NOT NULL,
            buffer_window_seconds INTEGER NOT NULL,
            clean_shutdown INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'ONLINE',
            watched_processes_json TEXT NOT NULL DEFAULT '[]',
            last_metrics_timestamp REAL
        )
        """
    )

    # Real telemetry history (rolling 5-minute persisted buffer; never polluted by simulations)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS metrics_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            formatted_time TEXT NOT NULL,
            cpu_percent REAL NOT NULL,
            memory_percent REAL NOT NULL,
            disk_percent REAL NOT NULL,
            net_sent INTEGER NOT NULL,
            net_recv INTEGER NOT NULL,
            active_processes_json TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT '',
            boot_time REAL NOT NULL DEFAULT 0
        )
        """
    )
    _ensure_columns(
        cursor,
        "metrics_history",
        {
            "device_id": "TEXT NOT NULL DEFAULT ''",
            "boot_time": "REAL NOT NULL DEFAULT 0",
        },
    )

    # System events log table (Flight recorder stream)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS events_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            formatted_time TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            source TEXT NOT NULL,
            message TEXT NOT NULL,
            details_json TEXT,
            device_id TEXT NOT NULL DEFAULT '',
            is_simulated INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    _ensure_columns(
        cursor,
        "events_log",
        {
            "device_id": "TEXT NOT NULL DEFAULT ''",
            "is_simulated": "INTEGER NOT NULL DEFAULT 0",
        },
    )

    # Recorded Incidents table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            id TEXT PRIMARY KEY,
            timestamp REAL NOT NULL,
            formatted_time TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            category TEXT NOT NULL,
            summary TEXT NOT NULL,
            metrics_snapshot_json TEXT NOT NULL,
            timeline_json TEXT NOT NULL,
            relationship_map_json TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT '',
            is_simulated INTEGER NOT NULL DEFAULT 0,
            verification_status TEXT NOT NULL DEFAULT 'SUSPECTED',
            incident_type TEXT NOT NULL DEFAULT 'UNKNOWN',
            fingerprint TEXT NOT NULL DEFAULT ''
        )
        """
    )
    _ensure_columns(
        cursor,
        "incidents",
        {
            "device_id": "TEXT NOT NULL DEFAULT ''",
            "is_simulated": "INTEGER NOT NULL DEFAULT 0",
            "verification_status": "TEXT NOT NULL DEFAULT 'SUSPECTED'",
            "incident_type": "TEXT NOT NULL DEFAULT 'UNKNOWN'",
            "fingerprint": "TEXT NOT NULL DEFAULT ''",
        },
    )

    # Forensic Reports table
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS forensic_reports (
            report_id TEXT PRIMARY KEY,
            incident_id TEXT NOT NULL,
            generated_at TEXT NOT NULL,
            report_json TEXT NOT NULL,
            device_id TEXT NOT NULL DEFAULT '',
            is_simulated INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (incident_id) REFERENCES incidents (id)
        )
        """
    )
    _ensure_columns(
        cursor,
        "forensic_reports",
        {
            "device_id": "TEXT NOT NULL DEFAULT ''",
            "is_simulated": "INTEGER NOT NULL DEFAULT 0",
        },
    )

    # Offline synchronization buffer for future cloud sync (local outbox with retry/backoff metadata)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS sync_queue (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            payload_type TEXT NOT NULL,
            idempotency_key TEXT UNIQUE NOT NULL,
            payload_json TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            retry_count INTEGER NOT NULL DEFAULT 0,
            next_retry_at REAL NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        )
        """
    )
    _ensure_columns(
        cursor,
        "sync_queue",
        {
            "next_retry_at": "REAL NOT NULL DEFAULT 0",
            "last_error": "TEXT NOT NULL DEFAULT ''",
        },
    )

    # Helpful indexes
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_metrics_timestamp ON metrics_history (timestamp)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_metrics_device_ts ON metrics_history (device_id, timestamp)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_sim_id ON events_log (is_simulated, id)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events_log (timestamp)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_incidents_sim_ts ON incidents (is_simulated, timestamp)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_incidents_fp_ts ON incidents (fingerprint, timestamp)"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_sync_status_created ON sync_queue (status, created_at)"
    )

    # Backfill legacy simulated rows cleanly during migration
    cursor.execute(
        """
        UPDATE incidents
        SET is_simulated = 1,
            verification_status = 'SIMULATED',
            incident_type = CASE WHEN incident_type = 'UNKNOWN' THEN 'SIMULATED_FAILURE' ELSE incident_type END
        WHERE is_simulated = 0 AND (UPPER(title) LIKE '%SIMULATED%' OR UPPER(id) LIKE '%SIM%')
        """
    )
    cursor.execute(
        """
        UPDATE events_log
        SET is_simulated = 1
        WHERE is_simulated = 0 AND (UPPER(source) = 'SIMULATION' OR message LIKE '[SIMULATION]%')
        """
    )

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Device & Agent State Persistence
# ---------------------------------------------------------------------------


def upsert_device(device_info: Dict[str, Any], db_path: Optional[str] = None) -> None:
    now = time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO devices (device_id, hostname_hash, os_family, os_release, architecture, cpu_count, first_seen, last_seen)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            hostname_hash = excluded.hostname_hash,
            os_family = excluded.os_family,
            os_release = excluded.os_release,
            architecture = excluded.architecture,
            cpu_count = excluded.cpu_count,
            last_seen = excluded.last_seen
        """,
        (
            device_info["device_id"],
            device_info.get("hostname_hash", ""),
            device_info.get("os_family", "unknown"),
            device_info.get("os_release", "unknown"),
            device_info.get("architecture", "unknown"),
            int(device_info.get("cpu_count", 1)),
            float(device_info.get("first_seen", now)),
            now,
        ),
    )
    conn.commit()
    conn.close()


def get_primary_device(db_path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM devices ORDER BY last_seen DESC LIMIT 1")
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def get_agent_state(
    device_id: Optional[str] = None, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    if device_id:
        cursor.execute("SELECT * FROM agent_state WHERE device_id = ?", (device_id,))
    else:
        cursor.execute("SELECT * FROM agent_state ORDER BY last_heartbeat DESC LIMIT 1")
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    data = dict(row)
    data["clean_shutdown"] = bool(data.get("clean_shutdown", 0))
    data["watched_processes"] = json.loads(data.get("watched_processes_json") or "[]")
    return data


def upsert_agent_state(
    device_id: str,
    agent_version: str,
    boot_time: float,
    started_at: float,
    last_heartbeat: float,
    sampling_interval: float,
    buffer_window_seconds: int,
    clean_shutdown: bool = False,
    status: str = "ONLINE",
    watched_processes: Optional[List[str]] = None,
    last_metrics_timestamp: Optional[float] = None,
    db_path: Optional[str] = None,
) -> None:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO agent_state (
            device_id, agent_version, boot_time, started_at, last_heartbeat,
            sampling_interval, buffer_window_seconds, clean_shutdown, status,
            watched_processes_json, last_metrics_timestamp
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET
            agent_version = excluded.agent_version,
            boot_time = excluded.boot_time,
            started_at = excluded.started_at,
            last_heartbeat = excluded.last_heartbeat,
            sampling_interval = excluded.sampling_interval,
            buffer_window_seconds = excluded.buffer_window_seconds,
            clean_shutdown = excluded.clean_shutdown,
            status = excluded.status,
            watched_processes_json = excluded.watched_processes_json,
            last_metrics_timestamp = COALESCE(excluded.last_metrics_timestamp, agent_state.last_metrics_timestamp)
        """,
        (
            device_id,
            agent_version,
            float(boot_time),
            float(started_at),
            float(last_heartbeat),
            float(sampling_interval),
            int(buffer_window_seconds),
            1 if clean_shutdown else 0,
            status,
            json.dumps(watched_processes or []),
            last_metrics_timestamp,
        ),
    )
    conn.commit()
    conn.close()


def mark_agent_shutdown(
    device_id: str,
    clean: bool = True,
    timestamp: Optional[float] = None,
    db_path: Optional[str] = None,
) -> None:
    now = timestamp if timestamp is not None else time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE agent_state
        SET clean_shutdown = ?, status = ?, last_heartbeat = ?
        WHERE device_id = ?
        """,
        (1 if clean else 0, "STOPPED" if clean else "INTERRUPTED", now, device_id),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Real Telemetry Metrics (Rolling 5-Minute Persisted Buffer)
# ---------------------------------------------------------------------------


def record_metric(
    cpu: float,
    memory: float,
    disk: float,
    net_sent: int,
    net_recv: int,
    processes: List[Dict[str, Any]],
    timestamp: Optional[float] = None,
    device_id: str = "",
    boot_time: float = 0.0,
    retention_seconds: int = DEFAULT_BUFFER_WINDOW_SECONDS,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    now = timestamp if timestamp is not None else time.time()
    formatted = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    proc_json = json.dumps(processes)

    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO metrics_history (
            timestamp, formatted_time, cpu_percent, memory_percent, disk_percent,
            net_sent, net_recv, active_processes_json, device_id, boot_time
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            formatted,
            float(cpu),
            float(memory),
            float(disk),
            int(net_sent),
            int(net_recv),
            proc_json,
            device_id,
            float(boot_time),
        ),
    )
    row_id = cursor.lastrowid

    if retention_seconds and retention_seconds > 0:
        cutoff = now - retention_seconds
        cursor.execute("DELETE FROM metrics_history WHERE timestamp < ?", (cutoff,))

    conn.commit()
    conn.close()

    return {
        "id": row_id,
        "timestamp": now,
        "formatted_time": formatted,
        "cpu_percent": float(cpu),
        "memory_percent": float(memory),
        "disk_percent": float(disk),
        "net_sent": int(net_sent),
        "net_recv": int(net_recv),
        "processes": processes,
        "device_id": device_id,
        "boot_time": float(boot_time),
    }


def _row_to_metric(r: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "timestamp": r["timestamp"],
        "formatted_time": r["formatted_time"],
        "cpu_percent": r["cpu_percent"],
        "memory_percent": r["memory_percent"],
        "disk_percent": r["disk_percent"],
        "net_sent": r["net_sent"],
        "net_recv": r["net_recv"],
        "processes": json.loads(r["active_processes_json"])
        if r["active_processes_json"]
        else [],
        "device_id": r["device_id"] if "device_id" in r.keys() else "",
        "boot_time": r["boot_time"] if "boot_time" in r.keys() else 0.0,
    }


def get_recent_metrics(
    limit: int = 60,
    device_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    if device_id:
        cursor.execute(
            "SELECT * FROM metrics_history WHERE device_id = ? ORDER BY timestamp DESC, id DESC LIMIT ?",
            (device_id, limit),
        )
    else:
        cursor.execute(
            "SELECT * FROM metrics_history ORDER BY timestamp DESC, id DESC LIMIT ?",
            (limit,),
        )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_metric(r) for r in reversed(rows)]


def get_metrics_window(
    start_ts: float,
    end_ts: float,
    device_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    if device_id:
        cursor.execute(
            """
            SELECT * FROM metrics_history
            WHERE device_id = ? AND timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp ASC, id ASC
            """,
            (device_id, start_ts, end_ts),
        )
    else:
        cursor.execute(
            """
            SELECT * FROM metrics_history
            WHERE timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp ASC, id ASC
            """,
            (start_ts, end_ts),
        )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_metric(r) for r in rows]


def prune_metrics_older_than(
    cutoff_ts: float, db_path: Optional[str] = None
) -> int:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM metrics_history WHERE timestamp < ?", (cutoff_ts,))
    deleted = cursor.rowcount
    conn.commit()
    conn.close()
    return deleted


# ---------------------------------------------------------------------------
# Event Stream Persistence (Separated Real vs Simulated)
# ---------------------------------------------------------------------------


def record_event(
    severity: str,
    category: str,
    source: str,
    message: str,
    details: Optional[Dict[str, Any]] = None,
    timestamp: Optional[float] = None,
    device_id: str = "",
    is_simulated: bool = False,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    now = timestamp if timestamp is not None else time.time()
    formatted_ms = (
        time.strftime("%H:%M:%S", time.localtime(now))
        + f".{int((now % 1) * 1000):03d}"
    )
    details_json = json.dumps(details or {})

    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO events_log (
            timestamp, formatted_time, severity, category, source, message,
            details_json, device_id, is_simulated
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            formatted_ms,
            severity,
            category,
            source,
            message,
            details_json,
            device_id,
            1 if is_simulated else 0,
        ),
    )
    row_id = cursor.lastrowid
    conn.commit()
    conn.close()

    return {
        "id": row_id,
        "timestamp": now,
        "formatted_time": formatted_ms,
        "severity": severity,
        "category": category,
        "source": source,
        "message": message,
        "details": details or {},
        "device_id": device_id,
        "is_simulated": bool(is_simulated),
    }


def _row_to_event(r: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": r["id"],
        "timestamp": r["timestamp"],
        "formatted_time": r["formatted_time"],
        "severity": r["severity"],
        "category": r["category"],
        "source": r["source"],
        "message": r["message"],
        "details": json.loads(r["details_json"]) if r["details_json"] else {},
        "device_id": r["device_id"] if "device_id" in r.keys() else "",
        "is_simulated": bool(r["is_simulated"]) if "is_simulated" in r.keys() else False,
    }


def get_events_stream(
    limit: int = 100,
    category_filter: Optional[str] = None,
    origin_filter: str = "ALL",
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()

    clauses: List[str] = []
    params: List[Any] = []

    if category_filter and category_filter != "ALL":
        clauses.append("category = ?")
        params.append(category_filter)

    origin_upper = (origin_filter or "ALL").upper()
    if origin_upper == "REAL":
        clauses.append("is_simulated = 0")
    elif origin_upper == "SIMULATED":
        clauses.append("is_simulated = 1")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    cursor.execute(
        f"SELECT * FROM events_log {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
        tuple(params),
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_event(r) for r in rows]


def get_events_window(
    start_ts: float,
    end_ts: float,
    include_simulated: bool = False,
    device_id: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()

    clauses = ["timestamp >= ?", "timestamp <= ?"]
    params: List[Any] = [start_ts, end_ts]

    if not include_simulated:
        clauses.append("is_simulated = 0")
    if device_id:
        clauses.append("(device_id = ? OR device_id = '')")
        params.append(device_id)

    cursor.execute(
        f"SELECT * FROM events_log WHERE {' AND '.join(clauses)} ORDER BY timestamp ASC, id ASC",
        tuple(params),
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_event(r) for r in rows]


# ---------------------------------------------------------------------------
# Incidents Persistence & Deduplication
# ---------------------------------------------------------------------------


def save_incident(
    incident_data: Dict[str, Any], db_path: Optional[str] = None
) -> None:
    is_sim = bool(incident_data.get("is_simulated", False))
    verification_status = incident_data.get(
        "verification_status", "SIMULATED" if is_sim else "SUSPECTED"
    )
    incident_type = incident_data.get(
        "incident_type", "SIMULATED_FAILURE" if is_sim else "UNKNOWN"
    )
    device_id = incident_data.get("device_id", "")
    fingerprint = incident_data.get("fingerprint", "")

    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT OR REPLACE INTO incidents (
            id, timestamp, formatted_time, title, severity, category, summary,
            metrics_snapshot_json, timeline_json, relationship_map_json,
            device_id, is_simulated, verification_status, incident_type, fingerprint
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            incident_data["id"],
            float(incident_data["timestamp"]),
            incident_data["formatted_time"],
            incident_data["title"],
            incident_data["severity"],
            incident_data["category"],
            incident_data["summary"],
            json.dumps(incident_data["metrics_snapshot"]),
            json.dumps(incident_data["timeline"]),
            json.dumps(incident_data["relationship_map"]),
            device_id,
            1 if is_sim else 0,
            verification_status,
            incident_type,
            fingerprint,
        ),
    )
    conn.commit()
    conn.close()


def _safe_json_loads(raw: Any, default: Any) -> Any:
    if raw is None or raw == "":
        return default
    try:
        parsed = json.loads(raw)
        return parsed if parsed is not None else default
    except (ValueError, TypeError):
        return default


def format_full_timestamp(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))


def format_clock_timestamp(ts: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(float(ts)))


def _row_to_incident(r: sqlite3.Row) -> Dict[str, Any]:
    keys = set(r.keys())
    raw_is_sim = bool(r["is_simulated"]) if "is_simulated" in keys else False
    title = str(r["title"] or "")
    inc_id = str(r["id"] or "")
    is_sim = raw_is_sim or ("SIMULATED" in title.upper()) or inc_id.upper().startswith("SIM")

    raw_ver = r["verification_status"] if "verification_status" in keys else ""
    if is_sim:
        verification_status = "SIMULATED"
    elif raw_ver:
        verification_status = str(raw_ver).upper()
    else:
        verification_status = "SUSPECTED"

    ts = float(r["timestamp"])
    formatted_time = str(r["formatted_time"] or "").strip() or format_full_timestamp(ts)

    metrics_snapshot = _safe_json_loads(r["metrics_snapshot_json"], {})
    if not isinstance(metrics_snapshot, dict):
        metrics_snapshot = {}
    timeline = _safe_json_loads(r["timeline_json"], [])
    if not isinstance(timeline, list):
        timeline = []
    relationship_map = _safe_json_loads(r["relationship_map_json"], {})
    if not isinstance(relationship_map, dict):
        relationship_map = {}

    incident_type = (
        str(r["incident_type"])
        if "incident_type" in keys and r["incident_type"]
        else ("SIMULATED_FAILURE" if is_sim else "UNKNOWN")
    )
    det_ctx = metrics_snapshot.get("detection_context")
    if isinstance(det_ctx, dict) and det_ctx.get("classification"):
        classification = str(det_ctx["classification"])
    elif is_sim:
        classification = "SIMULATED_SCENARIO"
    elif verification_status == "CONFIRMED":
        classification = "CONFIRMED_UNEXPECTED_FAILURE"
    elif verification_status == "OBSERVED":
        classification = "OBSERVED_PROCESS_TERMINATION"
    else:
        classification = "RESOURCE_ANOMALY"

    return {
        "id": inc_id,
        "timestamp": ts,
        "formatted_time": formatted_time,
        "title": title,
        "severity": str(r["severity"] or "WARN"),
        "category": str(r["category"] or "SYS.FAILURE"),
        "summary": str(r["summary"] or ""),
        "metrics_snapshot": metrics_snapshot,
        "timeline": timeline,
        "relationship_map": relationship_map,
        "device_id": str(r["device_id"] or "") if "device_id" in keys else "",
        "is_simulated": is_sim,
        "origin": "SIMULATED" if is_sim else "REAL",
        "verification_status": verification_status,
        "classification": classification,
        "incident_type": incident_type,
        "fingerprint": str(r["fingerprint"] or "") if "fingerprint" in keys else "",
    }


def get_all_incidents(
    origin_filter: str = "ALL",
    verification_filter: Optional[str] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()

    clauses: List[str] = []
    params: List[Any] = []

    origin_upper = (origin_filter or "ALL").upper()
    if origin_upper == "REAL":
        clauses.append("is_simulated = 0")
    elif origin_upper == "SIMULATED":
        clauses.append("is_simulated = 1")

    if verification_filter and verification_filter.upper() != "ALL":
        clauses.append("verification_status = ?")
        params.append(verification_filter.upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    cursor.execute(
        f"SELECT * FROM incidents {where_sql} ORDER BY timestamp DESC",
        tuple(params),
    )
    rows = cursor.fetchall()
    conn.close()
    return [_row_to_incident(r) for r in rows]


def get_incident_by_id(
    incident_id: str, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    r = cursor.fetchone()
    conn.close()
    return _row_to_incident(r) if r else None


def find_recent_incident_by_fingerprint(
    fingerprint: str,
    within_seconds: float,
    now_ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not fingerprint:
        return None
    now = now_ts if now_ts is not None else time.time()
    cutoff = now - within_seconds
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM incidents
        WHERE fingerprint = ? AND is_simulated = 0 AND timestamp >= ?
        ORDER BY timestamp DESC LIMIT 1
        """,
        (fingerprint, cutoff),
    )
    r = cursor.fetchone()
    conn.close()
    return _row_to_incident(r) if r else None


# ---------------------------------------------------------------------------
# Forensic Reports
# ---------------------------------------------------------------------------


def save_report(
    report_id: str,
    incident_id: str,
    generated_at: str,
    report_data: Dict[str, Any],
    device_id: str = "",
    is_simulated: bool = False,
    db_path: Optional[str] = None,
) -> None:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT OR REPLACE INTO forensic_reports (
            report_id, incident_id, generated_at, report_json, device_id, is_simulated
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            report_id,
            incident_id,
            generated_at,
            json.dumps(report_data),
            device_id,
            1 if is_simulated else 0,
        ),
    )
    conn.commit()
    conn.close()


def get_report_by_incident_id(
    incident_id: str, db_path: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM forensic_reports WHERE incident_id = ? ORDER BY generated_at DESC LIMIT 1",
        (incident_id,),
    )
    r = cursor.fetchone()
    conn.close()
    if not r:
        return None
    return {
        "report_id": r["report_id"],
        "incident_id": r["incident_id"],
        "generated_at": r["generated_at"],
        "device_id": r["device_id"] if "device_id" in r.keys() else "",
        "is_simulated": bool(r["is_simulated"]) if "is_simulated" in r.keys() else False,
        "data": _safe_json_loads(r["report_json"], {}),
    }


def get_all_reports(
    limit: int = 50, db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT * FROM forensic_reports ORDER BY generated_at DESC LIMIT ?",
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    reports: List[Dict[str, Any]] = []
    for r in rows:
        keys = set(r.keys())
        reports.append(
            {
                "report_id": r["report_id"],
                "incident_id": r["incident_id"],
                "generated_at": r["generated_at"],
                "device_id": r["device_id"] if "device_id" in keys else "",
                "is_simulated": bool(r["is_simulated"]) if "is_simulated" in keys else False,
                "data": _safe_json_loads(r["report_json"], {}),
            }
        )
    return reports


# ---------------------------------------------------------------------------
# Offline Sync Queue (Local Buffer for Future Cloud Sync)
# ---------------------------------------------------------------------------


def enqueue_sync_item(
    device_id: str,
    payload_type: str,
    idempotency_key: str,
    payload: Dict[str, Any],
    max_queue_items: int = 5000,
    timestamp: Optional[float] = None,
    db_path: Optional[str] = None,
) -> bool:
    """
    Persist an item to the offline sync queue. Returns True if newly inserted,
    False if skipped due to duplicate idempotency_key or simulated payload guard.
    """
    # Defense-in-depth: never persist simulated incidents or simulated events in sync_queue
    if isinstance(payload, dict):
        inner = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        if inner.get("is_simulated") or str(inner.get("origin", "")).upper() == "SIMULATED":
            return False
    now = timestamp if timestamp is not None else time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT OR IGNORE INTO sync_queue (
            device_id, payload_type, idempotency_key, payload_json,
            status, retry_count, created_at, updated_at
        )
        VALUES (?, ?, ?, ?, 'PENDING', 0, ?, ?)
        """,
        (
            device_id,
            payload_type,
            idempotency_key,
            json.dumps(payload),
            now,
            now,
        ),
    )
    inserted = cursor.rowcount > 0

    if max_queue_items and max_queue_items > 0:
        # Bound ALL unsent rows (PENDING + FAILED). FAILED rows are retry-eligible offline
        # backlog; excluding them let the queue grow without limit during a long outage.
        # When over the cap, shed the lowest-value, oldest rows first: EVENT, then
        # TELEMETRY_BATCH, and INCIDENT snapshots last.
        cursor.execute(
            "SELECT COUNT(*) FROM sync_queue WHERE status IN ('PENDING', 'FAILED')"
        )
        unsent_count = cursor.fetchone()[0]
        overflow = unsent_count - max_queue_items
        if overflow > 0:
            cursor.execute(
                """
                DELETE FROM sync_queue
                WHERE id IN (
                    SELECT id FROM sync_queue
                    WHERE status IN ('PENDING', 'FAILED')
                    ORDER BY
                        CASE payload_type
                            WHEN 'EVENT' THEN 0
                            WHEN 'TELEMETRY_BATCH' THEN 1
                            ELSE 2
                        END ASC,
                        created_at ASC,
                        id ASC
                    LIMIT ?
                )
                """,
                (overflow,),
            )

    conn.commit()
    conn.close()
    return inserted


def get_pending_sync_items(
    limit: int = 100, db_path: Optional[str] = None
) -> List[Dict[str, Any]]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM sync_queue
        WHERE status = 'PENDING'
        ORDER BY created_at ASC, id ASC
        LIMIT ?
        """,
        (limit,),
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "device_id": r["device_id"],
            "payload_type": r["payload_type"],
            "idempotency_key": r["idempotency_key"],
            "payload": json.loads(r["payload_json"]),
            "status": r["status"],
            "retry_count": r["retry_count"],
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def mark_sync_items_status(
    item_ids: List[int],
    status: str = "SYNCED",
    increment_retry: bool = False,
    db_path: Optional[str] = None,
) -> int:
    if not item_ids:
        return 0
    now = time.time()
    placeholders = ",".join("?" for _ in item_ids)
    conn = get_db(db_path)
    cursor = conn.cursor()
    if increment_retry:
        cursor.execute(
            f"""
            UPDATE sync_queue
            SET status = ?, retry_count = retry_count + 1, updated_at = ?
            WHERE id IN ({placeholders})
            """,
            (status, now, *item_ids),
        )
    else:
        cursor.execute(
            f"""
            UPDATE sync_queue
            SET status = ?, updated_at = ?
            WHERE id IN ({placeholders})
            """,
            (status, now, *item_ids),
        )
    updated = cursor.rowcount
    conn.commit()
    conn.close()
    return updated


def get_sync_queue_stats(db_path: Optional[str] = None) -> Dict[str, int]:
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT status, COUNT(*) AS cnt
        FROM sync_queue
        GROUP BY status
        """
    )
    counts = {"PENDING": 0, "SYNCED": 0, "FAILED": 0, "REJECTED": 0}
    for r in cursor.fetchall():
        counts[r["status"]] = r["cnt"]
    conn.close()
    return {
        "pending": counts["PENDING"],
        "synced": counts["SYNCED"],
        "failed": counts["FAILED"],
        "rejected": counts["REJECTED"],
        "total": sum(counts.values()),
    }


def get_sync_batch_ready(
    limit: int = 25,
    now_ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Fetch PENDING or retry-eligible FAILED sync items whose backoff window has elapsed.
    Prioritizes INCIDENT snapshots ahead of periodic telemetry batches.
    """
    now = float(now_ts) if now_ts is not None else time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM sync_queue
        WHERE status IN ('PENDING', 'FAILED')
          AND COALESCE(next_retry_at, 0) <= ?
        ORDER BY
            CASE WHEN payload_type = 'INCIDENT' THEN 0 ELSE 1 END ASC,
            created_at ASC,
            id ASC
        LIMIT ?
        """,
        (now, limit),
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "device_id": r["device_id"],
            "payload_type": r["payload_type"],
            "idempotency_key": r["idempotency_key"],
            "payload": _safe_json_loads(r["payload_json"], {}),
            "status": r["status"],
            "retry_count": r["retry_count"],
            "next_retry_at": r["next_retry_at"] if "next_retry_at" in r.keys() else 0.0,
            "last_error": r["last_error"] if "last_error" in r.keys() else "",
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def acknowledge_sync_keys(
    idempotency_keys: List[str],
    remove_acknowledged: bool = True,
    db_path: Optional[str] = None,
) -> int:
    """
    Remove (or mark SYNCED) items explicitly acknowledged by the cloud ingestion endpoint.
    """
    keys = [str(k) for k in (idempotency_keys or []) if k]
    if not keys:
        return 0
    placeholders = ",".join("?" for _ in keys)
    conn = get_db(db_path)
    cursor = conn.cursor()
    if remove_acknowledged:
        cursor.execute(
            f"DELETE FROM sync_queue WHERE idempotency_key IN ({placeholders})",
            tuple(keys),
        )
    else:
        now = time.time()
        cursor.execute(
            f"""
            UPDATE sync_queue
            SET status = 'SYNCED', last_error = '', updated_at = ?
            WHERE idempotency_key IN ({placeholders})
            """,
            (now, *keys),
        )
    affected = cursor.rowcount
    conn.commit()
    conn.close()
    return affected


def schedule_sync_retry(
    item_ids: List[int],
    backoff_seconds: float,
    error_message: str,
    now_ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> int:
    if not item_ids:
        return 0
    now = float(now_ts) if now_ts is not None else time.time()
    next_retry = now + max(1.0, float(backoff_seconds))
    err_text = str(error_message or "")[:300]
    placeholders = ",".join("?" for _ in item_ids)
    conn = get_db(db_path)
    cursor = conn.cursor()
    cursor.execute(
        f"""
        UPDATE sync_queue
        SET status = 'FAILED',
            retry_count = retry_count + 1,
            next_retry_at = ?,
            last_error = ?,
            updated_at = ?
        WHERE id IN ({placeholders})
        """,
        (next_retry, err_text, now, *item_ids),
    )
    updated = cursor.rowcount
    conn.commit()
    conn.close()
    return updated


def mark_sync_keys_rejected(
    key_reasons: Dict[str, str],
    now_ts: Optional[float] = None,
    db_path: Optional[str] = None,
) -> int:
    if not key_reasons:
        return 0
    now = float(now_ts) if now_ts is not None else time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()
    updated = 0
    for key, reason in key_reasons.items():
        if not key:
            continue
        cursor.execute(
            """
            UPDATE sync_queue
            SET status = 'REJECTED',
                last_error = ?,
                updated_at = ?
            WHERE idempotency_key = ?
            """,
            (str(reason or "REJECTED")[:300], now, key),
        )
        updated += cursor.rowcount
    conn.commit()
    conn.close()
    return updated


# ---------------------------------------------------------------------------
# Aggregate Statistics
# ---------------------------------------------------------------------------


def get_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    now = time.time()
    conn = get_db(db_path)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM events_log")
    total_events = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM events_log WHERE is_simulated = 0")
    real_events = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incidents")
    total_incidents = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incidents WHERE is_simulated = 0")
    real_incidents = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM incidents WHERE is_simulated = 1")
    simulated_incidents = cursor.fetchone()[0]

    cursor.execute(
        """
        SELECT started_at, last_heartbeat, sampling_interval, buffer_window_seconds, status
        FROM agent_state
        ORDER BY last_heartbeat DESC LIMIT 1
        """
    )
    agent_row = cursor.fetchone()

    window_seconds = (
        int(agent_row["buffer_window_seconds"])
        if agent_row and agent_row["buffer_window_seconds"]
        else DEFAULT_BUFFER_WINDOW_SECONDS
    )
    cursor.execute(
        "SELECT COUNT(*) FROM metrics_history WHERE timestamp >= ?",
        (now - window_seconds,),
    )
    buffer_samples = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM metrics_history")
    persisted_metrics_total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM sync_queue WHERE status = 'PENDING'")
    sync_pending = cursor.fetchone()[0]

    conn.close()

    uptime_seconds = 0
    if agent_row and agent_row["status"] == "ONLINE" and agent_row["started_at"]:
        sampling = float(agent_row["sampling_interval"] or 1.0)
        stale_threshold = max(10.0, sampling * 5.0)
        last_hb = float(agent_row["last_heartbeat"] or 0.0)
        if last_hb > 0 and (now - last_hb) <= stale_threshold:
            uptime_seconds = max(0, int(now - float(agent_row["started_at"])))

    return {
        "total_events": total_events,
        "real_events": real_events,
        "total_incidents": total_incidents,
        "real_incidents": real_incidents,
        "simulated_incidents": simulated_incidents,
        "buffer_samples": buffer_samples,
        "persisted_metrics_total": persisted_metrics_total,
        "uptime_seconds": uptime_seconds,
        "sync_pending": sync_pending,
    }


if __name__ == "__main__":
    init_db()
    print("Database initialized successfully.")
