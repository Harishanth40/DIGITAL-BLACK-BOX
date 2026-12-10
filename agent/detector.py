import time
import uuid
from typing import Any, Dict, List, Optional, Set

import database
from agent.buffer import RollingTelemetryBuffer
from agent.collector import is_idle_pseudo_process
from agent.config import AgentConfig
from agent.sync_buffer import OfflineSyncBuffer

VERIFICATION_CONFIRMED = "CONFIRMED"
VERIFICATION_OBSERVED = "OBSERVED"
VERIFICATION_SUSPECTED = "SUSPECTED"
VERIFICATION_SIMULATED = "SIMULATED"


class _ResourceTracker:
    """Tracks continuous threshold excursions with recovery hysteresis."""

    def __init__(self) -> None:
        self.warn_since: Optional[float] = None
        self.critical_since: Optional[float] = None
        self.suspected_latched: bool = False
        self.critical_latched: bool = False
        self.last_warn_event_ts: float = 0.0

    def reset_warn(self) -> None:
        self.warn_since = None
        self.suspected_latched = False

    def reset_critical(self) -> None:
        self.critical_since = None
        self.critical_latched = False


class AnomalyDetector:
    """
    Production-oriented incident & anomaly detection engine:
    - Sustained resource saturation (CPU, memory, disk) is ALWAYS classified as a
      resource anomaly (SUSPECTED), never as a confirmed application crash.
    - Monitored process disappearance/respawn is classified as an OBSERVED process
      termination (distinguished from a confirmed unexpected failure because polling
      cannot prove whether exit was abnormal vs intentional).
    - Unexpected OS reboot (boot_time changed without clean shutdown) is classified
      as a CONFIRMED unexpected failure; same-boot ungraceful gap is SUSPECTED.
    - Fingerprint + cooldown duplicate incident prevention.
    - Automatic incident snapshots built strictly from real recorded telemetry.
    """

    def __init__(
        self,
        device_id: str,
        config: AgentConfig,
        telemetry_buffer: RollingTelemetryBuffer,
        sync_buffer: Optional[OfflineSyncBuffer] = None,
        db_path: Optional[str] = None,
    ) -> None:
        self.device_id = device_id
        self.config = config
        self.telemetry_buffer = telemetry_buffer
        self.sync_buffer = sync_buffer
        self.db_path = db_path or config.db_path

        self._resource_trackers: Dict[str, _ResourceTracker] = {
            "cpu": _ResourceTracker(),
            "memory": _ResourceTracker(),
            "disk": _ResourceTracker(),
        }
        self._watched_pids: Dict[str, Set[int]] = {}
        self._recent_fingerprints: Dict[str, float] = {}

    def _generate_incident_id(self, timestamp: float) -> str:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(timestamp))
        suffix = uuid.uuid4().hex[:4].upper()
        return f"INC-{stamp}-{suffix}"

    def _is_duplicate(self, fingerprint: str, now_ts: float) -> bool:
        cooldown = self.config.dedup_cooldown_seconds
        last_mem = self._recent_fingerprints.get(fingerprint)
        if last_mem is not None and (now_ts - last_mem) < cooldown:
            return True

        existing = database.find_recent_incident_by_fingerprint(
            fingerprint=fingerprint,
            within_seconds=cooldown,
            now_ts=now_ts,
            db_path=self.db_path,
        )
        if existing is not None:
            self._recent_fingerprints[fingerprint] = float(existing["timestamp"])
            return True
        return False

    def _record_real_event(
        self,
        severity: str,
        category: str,
        source: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
        timestamp: Optional[float] = None,
        queue_for_sync: bool = True,
    ) -> Dict[str, Any]:
        ev = database.record_event(
            severity=severity,
            category=category,
            source=source,
            message=message,
            details=details,
            timestamp=timestamp,
            device_id=self.device_id,
            is_simulated=False,
            db_path=self.db_path,
        )
        if queue_for_sync and self.sync_buffer is not None:
            self.sync_buffer.enqueue_event(ev)
        return ev

    def _build_timeline(
        self,
        snapshot_end_ts: float,
        history: List[Dict[str, Any]],
        trigger_category: str,
        trigger_severity: str,
        trigger_message: str,
    ) -> List[Dict[str, Any]]:
        window = self.config.buffer_window_seconds
        start_ts = snapshot_end_ts - window

        timeline: List[Dict[str, Any]] = []

        if history:
            first = history[0]
            timeline.append(
                {
                    "timestamp": first["formatted_time"],
                    "offset": int(first["offset_seconds"]),
                    "category": "TELEMETRY",
                    "event": (
                        f"Window baseline recorded: CPU {first['cpu_percent']}%, "
                        f"RAM {first['memory_percent']}%, Disk {first['disk_percent']}%"
                    ),
                    "severity": "INFO",
                }
            )

            peak_cpu = max(history, key=lambda s: s["cpu_percent"])
            if peak_cpu["cpu_percent"] >= self.config.cpu_warn_threshold:
                timeline.append(
                    {
                        "timestamp": peak_cpu["formatted_time"],
                        "offset": int(peak_cpu["offset_seconds"]),
                        "category": "RESOURCE",
                        "event": f"Observed peak CPU load: {peak_cpu['cpu_percent']}%",
                        "severity": "CRITICAL"
                        if peak_cpu["cpu_percent"] >= self.config.cpu_critical_threshold
                        else "WARN",
                    }
                )

            peak_mem = max(history, key=lambda s: s["memory_percent"])
            if peak_mem["memory_percent"] >= self.config.memory_warn_threshold:
                timeline.append(
                    {
                        "timestamp": peak_mem["formatted_time"],
                        "offset": int(peak_mem["offset_seconds"]),
                        "category": "RESOURCE",
                        "event": f"Observed peak memory usage: {peak_mem['memory_percent']}%",
                        "severity": "CRITICAL"
                        if peak_mem["memory_percent"] >= self.config.memory_critical_threshold
                        else "WARN",
                    }
                )

        db_events = database.get_events_window(
            start_ts=start_ts,
            end_ts=snapshot_end_ts,
            include_simulated=False,
            device_id=self.device_id,
            db_path=self.db_path,
        )
        for ev in db_events[-12:]:
            ev_ts = float(ev["timestamp"])
            offset = round(ev_ts - snapshot_end_ts)
            timeline.append(
                {
                    "timestamp": time.strftime("%H:%M:%S", time.localtime(ev_ts)),
                    "offset": int(offset),
                    "category": ev["category"],
                    "event": ev["message"],
                    "severity": ev["severity"],
                }
            )

        timeline.append(
            {
                "timestamp": time.strftime("%H:%M:%S", time.localtime(snapshot_end_ts)),
                "offset": 0,
                "category": trigger_category,
                "event": trigger_message,
                "severity": trigger_severity,
            }
        )

        seen = set()
        deduped: List[Dict[str, Any]] = []
        for item in sorted(timeline, key=lambda x: x["offset"]):
            sig = (item["offset"], item["event"])
            if sig not in seen:
                seen.add(sig)
                deduped.append(item)
        return deduped

    def _build_relationship_map(
        self,
        snapshot: Dict[str, Any],
        incident_type: str,
        incident_label: str,
        severity: str,
    ) -> Dict[str, Any]:
        nodes: List[Dict[str, Any]] = []
        links: List[Dict[str, Any]] = []

        idx = 1

        def add_signal(label: str, category: str, sev: str, edge_label: str) -> None:
            nonlocal idx
            nid = f"n{idx}"
            idx += 1
            nodes.append(
                {"id": nid, "label": label, "category": category, "severity": sev}
            )
            links.append({"source": nid, "target": "n_end", "label": edge_label})

        if snapshot.get("cpu_peak", 0) >= self.config.cpu_warn_threshold:
            sev = (
                "CRITICAL"
                if snapshot["cpu_peak"] >= self.config.cpu_critical_threshold
                else "WARN"
            )
            add_signal(
                f"CPU {snapshot['cpu_peak']}%", "RESOURCE", sev, "Observed near window"
            )

        if snapshot.get("memory_peak", 0) >= self.config.memory_warn_threshold:
            sev = (
                "CRITICAL"
                if snapshot["memory_peak"] >= self.config.memory_critical_threshold
                else "WARN"
            )
            add_signal(
                f"RAM {snapshot['memory_peak']}%", "RESOURCE", sev, "Memory pressure"
            )

        if snapshot.get("disk_peak", 0) >= self.config.disk_warn_threshold:
            sev = (
                "CRITICAL"
                if snapshot["disk_peak"] >= self.config.disk_critical_threshold
                else "WARN"
            )
            add_signal(
                f"DISK {snapshot['disk_peak']}%", "RESOURCE", sev, "Storage saturation"
            )

        history = snapshot.get("history", [])
        if history:
            last_procs = [
                p
                for p in (history[-1].get("processes") or [])
                if not is_idle_pseudo_process(p.get("pid"), p.get("name"))
            ]
            if last_procs:
                top_proc = last_procs[0]
                add_signal(
                    f"PROC: {top_proc['name'][:14]}",
                    "APPLICATION",
                    "WARN",
                    "Top active process",
                )

        if not nodes:
            add_signal(
                f"SAMPLES: {snapshot.get('sample_count', 0)}",
                "TELEMETRY",
                "INFO",
                "Pre-incident record",
            )

        final_category = "RESOURCE"
        if incident_type in ("UNEXPECTED_RESTART", "AGENT_INTERRUPTION"):
            final_category = "SYS.FAILURE"
        elif incident_type in ("PROCESS_TERMINATED", "PROCESS_RESTARTED"):
            final_category = "APPLICATION"

        nodes.append(
            {
                "id": "n_end",
                "label": incident_label[:24],
                "category": final_category,
                "severity": severity,
            }
        )

        return {
            "title": "OBSERVED EVENT RELATIONSHIP GRAPH",
            "disclaimer": "Events observed near failure window. Does not establish definitive root cause.",
            "nodes": nodes,
            "links": links,
        }

    def _create_incident(
        self,
        incident_type: str,
        title: str,
        severity: str,
        category: str,
        summary: str,
        verification_status: str,
        fingerprint: str,
        incident_ts: float,
        snapshot_end_ts: Optional[float] = None,
        map_label: Optional[str] = None,
        classification: Optional[str] = None,
        extra_details: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        if self._is_duplicate(fingerprint, incident_ts):
            return None

        snap_ts = snapshot_end_ts if snapshot_end_ts is not None else incident_ts
        snapshot = self.telemetry_buffer.snapshot_for_incident(
            incident_ts=snap_ts, window_seconds=self.config.buffer_window_seconds
        )
        snapshot["snapshot_end_timestamp"] = snap_ts
        context: Dict[str, Any] = dict(extra_details or {})
        if classification:
            context["classification"] = classification
        if context:
            snapshot["detection_context"] = context

        timeline = self._build_timeline(
            snapshot_end_ts=snap_ts,
            history=snapshot["history"],
            trigger_category=category,
            trigger_severity=severity,
            trigger_message=summary,
        )
        rel_map = self._build_relationship_map(
            snapshot=snapshot,
            incident_type=incident_type,
            incident_label=map_label or incident_type.replace("_", " "),
            severity=severity,
        )

        incident_id = self._generate_incident_id(incident_ts)
        formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(incident_ts))

        incident_data: Dict[str, Any] = {
            "id": incident_id,
            "timestamp": incident_ts,
            "formatted_time": formatted_time,
            "title": title,
            "severity": severity,
            "category": category,
            "summary": summary,
            "metrics_snapshot": snapshot,
            "timeline": timeline,
            "relationship_map": rel_map,
            "device_id": self.device_id,
            "is_simulated": False,
            "origin": "REAL",
            "verification_status": verification_status,
            "classification": classification or verification_status,
            "incident_type": incident_type,
            "fingerprint": fingerprint,
        }

        database.save_incident(incident_data, db_path=self.db_path)
        self._recent_fingerprints[fingerprint] = incident_ts

        self._record_real_event(
            severity=severity,
            category=category,
            source="DETECTOR",
            message=f"[{verification_status}] {title}: {summary}",
            details={
                "incident_id": incident_id,
                "incident_type": incident_type,
                "verification_status": verification_status,
                "classification": classification or verification_status,
                **(extra_details or {}),
            },
            timestamp=incident_ts,
        )

        if self.sync_buffer is not None:
            self.sync_buffer.enqueue_incident(incident_data)

        return incident_data

    # ------------------------------------------------------------------
    # 1. Unexpected Restart & Interruption Detection (called on startup)
    # ------------------------------------------------------------------

    def check_startup_anomalies(
        self,
        previous_state: Optional[Dict[str, Any]],
        current_boot_time: float,
        now_ts: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Compares current OS boot time and prior agent shutdown state to detect
        confirmed unexpected reboots vs suspected monitoring interruptions.
        Must be invoked BEFORE new metrics prune the persisted rolling buffer.
        """
        now = float(now_ts) if now_ts is not None else time.time()
        incidents: List[Dict[str, Any]] = []

        if not previous_state:
            return incidents

        prev_boot = float(previous_state.get("boot_time") or 0.0)
        prev_heartbeat = float(previous_state.get("last_heartbeat") or 0.0)
        was_clean = bool(previous_state.get("clean_shutdown", False))

        # Boot time changed by >5s -> host rebooted
        if prev_boot > 0 and current_boot_time > 0 and abs(current_boot_time - prev_boot) > 5.0:
            if not was_clean:
                downtime = max(0, round(now - prev_heartbeat)) if prev_heartbeat else 0
                fp = f"{self.device_id}:UNEXPECTED_RESTART:{int(prev_boot)}"
                inc = self._create_incident(
                    incident_type="UNEXPECTED_RESTART",
                    title="CONFIRMED UNEXPECTED SYSTEM RESTART DETECTED",
                    severity="CRITICAL",
                    category="SYS.FAILURE",
                    summary=(
                        f"Host boot timestamp changed without a clean agent shutdown "
                        f"(observed gap: {downtime}s). Pre-reboot telemetry preserved."
                    ),
                    verification_status=VERIFICATION_CONFIRMED,
                    classification="CONFIRMED_UNEXPECTED_FAILURE",
                    fingerprint=fp,
                    incident_ts=now,
                    snapshot_end_ts=prev_heartbeat if prev_heartbeat > 0 else now,
                    map_label="UNEXPECTED REBOOT",
                    extra_details={
                        "previous_boot_time": prev_boot,
                        "current_boot_time": current_boot_time,
                        "last_heartbeat": prev_heartbeat,
                        "observed_gap_seconds": downtime,
                    },
                )
                if inc:
                    incidents.append(inc)
            else:
                self._record_real_event(
                    severity="INFO",
                    category="SYS.INIT",
                    source="DETECTOR",
                    message="Host restarted after a clean agent shutdown.",
                    details={
                        "previous_boot_time": prev_boot,
                        "current_boot_time": current_boot_time,
                    },
                    timestamp=now,
                )
            return incidents

        # Same boot_time, ungraceful prior termination with significant gap -> SUSPECTED interruption
        gap = (now - prev_heartbeat) if prev_heartbeat > 0 else 0.0
        if not was_clean and gap >= self.config.unexpected_gap_seconds:
            fp = f"{self.device_id}:AGENT_INTERRUPTION:{int(prev_heartbeat)}"
            inc = self._create_incident(
                incident_type="AGENT_INTERRUPTION",
                title="SUSPECTED UNEXPECTED MONITORING INTERRUPTION",
                severity="WARN",
                category="SYS.FAILURE",
                summary=(
                    f"Monitoring agent stopped without clean shutdown on the same boot session "
                    f"(telemetry gap: {int(gap)}s). Possible freeze, power sleep, or forced termination."
                ),
                verification_status=VERIFICATION_SUSPECTED,
                classification="SUSPECTED_INTERRUPTION",
                fingerprint=fp,
                incident_ts=now,
                snapshot_end_ts=prev_heartbeat,
                map_label="AGENT INTERRUPTION",
                extra_details={
                    "last_heartbeat": prev_heartbeat,
                    "observed_gap_seconds": round(gap, 1),
                },
            )
            if inc:
                incidents.append(inc)

        return incidents

    # ------------------------------------------------------------------
    # 2. Live Telemetry Sample Evaluation (Resource + Watched Processes)
    # ------------------------------------------------------------------

    def evaluate_sample(self, sample: Dict[str, Any]) -> List[Dict[str, Any]]:
        now = float(sample.get("timestamp", time.time()))
        created: List[Dict[str, Any]] = []

        resource_specs = [
            (
                "cpu",
                "CPU",
                float(sample.get("cpu_percent", 0.0)),
                self.config.cpu_warn_threshold,
                self.config.cpu_critical_threshold,
            ),
            (
                "memory",
                "MEMORY",
                float(sample.get("memory_percent", 0.0)),
                self.config.memory_warn_threshold,
                self.config.memory_critical_threshold,
            ),
            (
                "disk",
                "DISK",
                float(sample.get("disk_percent", 0.0)),
                self.config.disk_warn_threshold,
                self.config.disk_critical_threshold,
            ),
        ]

        for key, label, value, warn_thresh, crit_thresh in resource_specs:
            inc = self._evaluate_resource(
                key=key,
                label=label,
                value=value,
                warn_thresh=warn_thresh,
                crit_thresh=crit_thresh,
                now_ts=now,
            )
            if inc:
                created.append(inc)

        watched_map = sample.get("watched_processes") or {}
        if watched_map:
            created.extend(self._evaluate_watched_processes(watched_map, now))

        return created

    def _evaluate_resource(
        self,
        key: str,
        label: str,
        value: float,
        warn_thresh: float,
        crit_thresh: float,
        now_ts: float,
    ) -> Optional[Dict[str, Any]]:
        tracker = self._resource_trackers[key]
        hysteresis = self.config.recovery_hysteresis
        incident: Optional[Dict[str, Any]] = None

        # Sustained warning excursion -> SUSPECTED resource anomaly
        if value >= warn_thresh:
            if tracker.warn_since is None:
                tracker.warn_since = now_ts
            warn_elapsed = now_ts - tracker.warn_since

            if (now_ts - tracker.last_warn_event_ts) >= 10.0:
                tracker.last_warn_event_ts = now_ts
                self._record_real_event(
                    severity="CRITICAL" if value >= crit_thresh else "WARN",
                    category="RESOURCE",
                    source=label,
                    message=f"{label} threshold exceeded: {value:.1f}% (sustained {int(warn_elapsed)}s)",
                    details={
                        "metric": key,
                        "value": round(value, 1),
                        "sustained_seconds": round(warn_elapsed, 1),
                    },
                    timestamp=now_ts,
                    queue_for_sync=False,
                )

            if (
                not tracker.suspected_latched
                and warn_elapsed >= self.config.sustained_warn_seconds
            ):
                tracker.suspected_latched = True
                fp = f"{self.device_id}:SUSTAINED_{label}_ANOMALY"
                incident = self._create_incident(
                    incident_type=f"SUSTAINED_{label}_ANOMALY",
                    title=f"SUSPECTED SUSTAINED {label} ANOMALY ({value:.1f}%)",
                    severity="WARN",
                    category="RESOURCE",
                    summary=(
                        f"{label} utilization remained at or above {warn_thresh:.0f}% "
                        f"for {int(warn_elapsed)}s (current: {value:.1f}%). "
                        f"Classified as a resource anomaly, not a confirmed application crash."
                    ),
                    verification_status=VERIFICATION_SUSPECTED,
                    classification="RESOURCE_ANOMALY",
                    fingerprint=fp,
                    incident_ts=now_ts,
                    map_label=f"{label} ANOMALY",
                    extra_details={
                        "metric": key,
                        "threshold": warn_thresh,
                        "observed_value": round(value, 1),
                        "sustained_seconds": round(warn_elapsed, 1),
                    },
                )
        elif value <= (warn_thresh - hysteresis):
            tracker.reset_warn()

        # Sustained critical saturation -> STILL a resource anomaly (SUSPECTED), NOT a confirmed app crash
        if value >= crit_thresh:
            if tracker.critical_since is None:
                tracker.critical_since = now_ts
            crit_elapsed = now_ts - tracker.critical_since

            if (
                not tracker.critical_latched
                and crit_elapsed >= self.config.sustained_critical_seconds
            ):
                tracker.critical_latched = True
                fp = f"{self.device_id}:SUSTAINED_{label}_SATURATION"
                crit_inc = self._create_incident(
                    incident_type=f"SUSTAINED_{label}_SATURATION",
                    title=f"CRITICAL {label} SATURATION ANOMALY ({value:.1f}%)",
                    severity="CRITICAL",
                    category="RESOURCE",
                    summary=(
                        f"{label} utilization remained at or above critical saturation threshold "
                        f"{crit_thresh:.0f}% for {int(crit_elapsed)}s (current: {value:.1f}%). "
                        f"Classified as a severe resource saturation anomaly; does not confirm an application crash."
                    ),
                    verification_status=VERIFICATION_SUSPECTED,
                    classification="RESOURCE_ANOMALY",
                    fingerprint=fp,
                    incident_ts=now_ts,
                    map_label=f"{label} SATURATION",
                    extra_details={
                        "metric": key,
                        "threshold": crit_thresh,
                        "observed_value": round(value, 1),
                        "sustained_seconds": round(crit_elapsed, 1),
                    },
                )
                if crit_inc:
                    incident = crit_inc
        elif value <= (crit_thresh - hysteresis):
            tracker.reset_critical()

        return incident

    def _evaluate_watched_processes(
        self, watched_map: Dict[str, List[int]], now_ts: float
    ) -> List[Dict[str, Any]]:
        incidents: List[Dict[str, Any]] = []

        for proc_name, pids in watched_map.items():
            curr_pids = set(pids or [])
            prev_pids = self._watched_pids.get(proc_name)

            if prev_pids is None:
                self._watched_pids[proc_name] = curr_pids
                if curr_pids:
                    self._record_real_event(
                        severity="INFO",
                        category="APPLICATION",
                        source="WATCHDOG",
                        message=f"Monitored process active: {proc_name} (PIDs: {sorted(curr_pids)})",
                        details={"process": proc_name, "pids": sorted(curr_pids)},
                        timestamp=now_ts,
                        queue_for_sync=False,
                    )
                continue

            # Case 1: Previously running monitored process disappeared -> OBSERVED termination (not confirmed crash)
            if prev_pids and not curr_pids:
                fp = f"{self.device_id}:PROCESS_TERMINATED:{proc_name.lower()}"
                inc = self._create_incident(
                    incident_type="PROCESS_TERMINATED",
                    title=f"OBSERVED MONITORED PROCESS TERMINATION: {proc_name}",
                    severity="WARN",
                    category="APPLICATION",
                    summary=(
                        f"Monitored process '{proc_name}' (previous PIDs: {sorted(prev_pids)}) "
                        f"is no longer running. Observed process termination does not by itself "
                        f"confirm an unexpected crash vs an intentional stop."
                    ),
                    verification_status=VERIFICATION_OBSERVED,
                    classification="OBSERVED_PROCESS_TERMINATION",
                    fingerprint=fp,
                    incident_ts=now_ts,
                    map_label=f"EXIT: {proc_name[:16]}",
                    extra_details={
                        "process": proc_name,
                        "previous_pids": sorted(prev_pids),
                        "current_pids": [],
                    },
                )
                if inc:
                    incidents.append(inc)

            # Case 2: All previously tracked PIDs vanished and new PIDs replaced them -> OBSERVED process restart
            elif prev_pids and curr_pids and prev_pids.isdisjoint(curr_pids):
                fp = f"{self.device_id}:PROCESS_RESTARTED:{proc_name.lower()}"
                inc = self._create_incident(
                    incident_type="PROCESS_RESTARTED",
                    title=f"OBSERVED MONITORED PROCESS RESTART: {proc_name}",
                    severity="WARN",
                    category="APPLICATION",
                    summary=(
                        f"Monitored process '{proc_name}' exited (previous PIDs: {sorted(prev_pids)}) "
                        f"and respawned with new PIDs: {sorted(curr_pids)}. Observed PID turnover "
                        f"does not by itself confirm an unexpected failure vs a planned restart."
                    ),
                    verification_status=VERIFICATION_OBSERVED,
                    classification="OBSERVED_PROCESS_TERMINATION",
                    fingerprint=fp,
                    incident_ts=now_ts,
                    map_label=f"RESPAWN: {proc_name[:14]}",
                    extra_details={
                        "process": proc_name,
                        "previous_pids": sorted(prev_pids),
                        "current_pids": sorted(curr_pids),
                    },
                )
                if inc:
                    incidents.append(inc)

            self._watched_pids[proc_name] = curr_pids

        return incidents
