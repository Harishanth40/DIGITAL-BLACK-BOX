"""
Simulated incident generator for Digital Black Box demo & training mode.

Real host monitoring has been separated into the standalone `agent/` package
(`python -m agent`). Simulated incidents generated here are strictly segregated
from real telemetry (`metrics_history` is never modified) and tagged with
`is_simulated=True` and `verification_status="SIMULATED"`.
"""

import random
import time
from typing import Any, Dict, Optional

import database


def trigger_simulation(
    db_path: Optional[str] = None, device_id: str = ""
) -> Dict[str, Any]:
    """
    Generates a realistic 5-minute pre-incident window and simulated failure scenario
    without modifying the host system or polluting real telemetry tables.
    """
    database.init_db(db_path=db_path)

    now = time.time()
    incident_id = f"SIM-{random.randint(1000, 9999)}"
    formatted_time = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))

    # Build 300 seconds (5 mins) of synthetic telemetry strictly inside the incident snapshot
    pre_metrics = []
    base_cpu = 25.0
    base_mem = 48.0
    base_net = 1200

    for t_off in range(300, -1, -5):
        t_stamp = now - t_off
        t_fmt = time.strftime("%H:%M:%S", time.localtime(t_stamp))
        progress = (300 - t_off) / 300.0

        if progress < 0.4:
            cpu = min(99.0, max(10.0, base_cpu + random.uniform(-5, 5)))
            mem = min(99.0, max(30.0, base_mem + random.uniform(-2, 2)))
            net = int(base_net + random.uniform(-300, 500))
            proc_name = "browser_sim.exe"
            proc_cpu = cpu * 0.4
        elif progress < 0.7:
            cpu = min(99.0, max(45.0, 45.0 + (progress - 0.4) * 100))
            mem = min(99.0, max(60.0, 60.0 + (progress - 0.4) * 80))
            net = int(base_net * 4 + random.uniform(0, 5000))
            proc_name = "render_worker.exe"
            proc_cpu = cpu * 0.7
        else:
            cpu = min(100.0, 88.0 + (progress - 0.7) * 40.0 + random.uniform(-2, 2))
            mem = min(99.5, 82.0 + (progress - 0.7) * 55.0)
            net = max(0, int(base_net * (1.0 - (progress - 0.7) * 3)))
            proc_name = "render_worker.exe [UNRESPONSIVE]"
            proc_cpu = cpu * 0.95

        sample_procs = [
            {
                "pid": 4812,
                "name": proc_name,
                "cpu": round(proc_cpu, 1),
                "mem": round(mem * 0.5, 1),
            },
            {"pid": 1024, "name": "system_core.exe", "cpu": 4.2, "mem": 3.1},
            {"pid": 2108, "name": "network_daemon.exe", "cpu": 2.1, "mem": 1.8},
            {"pid": 3310, "name": "blackbox_agent.exe", "cpu": 1.5, "mem": 2.4},
        ]

        pre_metrics.append(
            {
                "timestamp": t_stamp,
                "offset_seconds": -t_off,
                "formatted_time": t_fmt,
                "cpu_percent": round(cpu, 1),
                "memory_percent": round(mem, 1),
                "disk_percent": 42.5,
                "net_sent": net,
                "net_recv": int(net * 1.5),
                "processes": sample_procs,
            }
        )

    t_start_fmt = time.strftime("%H:%M:%S", time.localtime(now - 300))
    t_1_fmt = time.strftime("%H:%M:%S", time.localtime(now - 210))
    t_2_fmt = time.strftime("%H:%M:%S", time.localtime(now - 140))
    t_3_fmt = time.strftime("%H:%M:%S", time.localtime(now - 75))
    t_4_fmt = time.strftime("%H:%M:%S", time.localtime(now - 35))
    t_5_fmt = time.strftime("%H:%M:%S", time.localtime(now - 15))
    t_fail_fmt = time.strftime("%H:%M:%S", time.localtime(now))

    timeline_events = [
        {
            "timestamp": t_start_fmt,
            "offset": -300,
            "category": "APPLICATION",
            "event": "Render Worker Process Initialized (PID: 4812)",
            "severity": "INFO",
        },
        {
            "timestamp": t_1_fmt,
            "offset": -210,
            "category": "RESOURCE",
            "event": "Memory Leak Detected: Heap ↑ 72%",
            "severity": "WARN",
        },
        {
            "timestamp": t_2_fmt,
            "offset": -140,
            "category": "RESOURCE",
            "event": "Memory Saturation Threshold Reached ↑ 88%",
            "severity": "WARN",
        },
        {
            "timestamp": t_3_fmt,
            "offset": -75,
            "category": "NETWORK",
            "event": "Socket Connection Timeout / Packet Loss Detected",
            "severity": "WARN",
        },
        {
            "timestamp": t_4_fmt,
            "offset": -35,
            "category": "RESOURCE",
            "event": "CPU Thermal/Throttling Spike ↑ 96%",
            "severity": "CRITICAL",
        },
        {
            "timestamp": t_5_fmt,
            "offset": -15,
            "category": "APPLICATION",
            "event": "Process PID 4812 Unresponsive / Thread Deadlock",
            "severity": "CRITICAL",
        },
        {
            "timestamp": t_fail_fmt,
            "offset": 0,
            "category": "SYS.FAILURE",
            "event": "APPLICATION FAILURE: Simulated Core Dump Captured",
            "severity": "CRITICAL",
        },
    ]

    # Record simulated events strictly marked with is_simulated=True
    for ev in timeline_events:
        database.record_event(
            severity=ev["severity"],
            category=ev["category"],
            source="SIMULATION",
            message=f"[SIMULATION] {ev['event']}",
            details={"incident_id": incident_id, "simulation_mode": True},
            timestamp=now + ev["offset"],
            device_id=device_id,
            is_simulated=True,
            db_path=db_path,
        )

    relationship_map = {
        "title": "OBSERVED EVENT RELATIONSHIP GRAPH",
        "disclaimer": "Events observed near failure window. Does not establish definitive root cause.",
        "nodes": [
            {"id": "n1", "label": "MEMORY LEAK", "category": "RESOURCE", "severity": "WARN"},
            {"id": "n2", "label": "NETWORK TIMEOUT", "category": "NETWORK", "severity": "WARN"},
            {"id": "n3", "label": "HIGH CPU SATURATION", "category": "RESOURCE", "severity": "CRITICAL"},
            {"id": "n4", "label": "THREAD DEADLOCK", "category": "APPLICATION", "severity": "CRITICAL"},
            {"id": "n5", "label": "APPLICATION FAILURE", "category": "SYS.FAILURE", "severity": "CRITICAL"},
        ],
        "links": [
            {"source": "n1", "target": "n3", "label": "Triggered Swapping"},
            {"source": "n2", "target": "n4", "label": "Blocking I/O"},
            {"source": "n3", "target": "n4", "label": "CPU Starvation"},
            {"source": "n4", "target": "n5", "label": "Process Termination"},
        ],
    }

    incident_data: Dict[str, Any] = {
        "id": incident_id,
        "timestamp": now,
        "formatted_time": formatted_time,
        "title": f"SIMULATED APPLICATION FAILURE ({incident_id} RECONSTRUCTION)",
        "severity": "CRITICAL",
        "category": "SYS.FAILURE",
        "summary": "Simulated thread deadlock and resource saturation scenario (isolated from real telemetry).",
        "metrics_snapshot": {
            "cpu_peak": max(m["cpu_percent"] for m in pre_metrics),
            "memory_peak": max(m["memory_percent"] for m in pre_metrics),
            "disk_peak": 42.5,
            "duration_seconds": 300,
            "window_seconds": 300,
            "sample_count": len(pre_metrics),
            "history": pre_metrics,
        },
        "timeline": timeline_events,
        "relationship_map": relationship_map,
        "device_id": device_id,
        "is_simulated": True,
        "origin": "SIMULATED",
        "verification_status": "SIMULATED",
        "incident_type": "SIMULATED_FAILURE",
        "fingerprint": "",
    }

    database.save_incident(incident_data, db_path=db_path)
    return incident_data


class IncidentSimulator:
    """Wrapper maintaining clean interface for simulation mode."""

    def trigger_simulation(
        self, db_path: Optional[str] = None, device_id: str = ""
    ) -> Dict[str, Any]:
        return trigger_simulation(db_path=db_path, device_id=device_id)


global_simulator = IncidentSimulator()
