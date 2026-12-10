"""
Packaged Windows Monitoring Agent Entrypoint (`DigitalBlackBoxAgent.exe`).

Provides explicit monitoring consent enforcement, secure single-use pairing,
redacted credential status inspection, and standalone 1 Hz telemetry execution.
Never embeds private keys, `.env` files, or customer credentials.
"""

from datetime import datetime, timezone
import json
import os
import sys
from typing import List, Optional

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(os.path.dirname(_THIS_DIR))
for _candidate in (_THIS_DIR, _REPO_ROOT):
    if os.path.isdir(os.path.join(_candidate, "agent")) and _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from agent.config import AgentConfig
from agent.credentials import DeviceCredentialStore
from agent.runner import main as agent_runner_main

CONSENT_DISCLOSURE = (
    "DIGITAL BLACK BOX — EXPLICIT MONITORING CONSENT\n"
    "Install and run ONLY on computers you own or are authorized to monitor.\n"
    "Collected: CPU %, RAM %, disk %, network byte deltas, top non-sensitive process\n"
    "summaries (PID, name, CPU%, RAM%, status), SHA-256 hostname hash, OS/boot info.\n"
    "Never collected: passwords, keys, keystrokes, clipboard, screenshots, file contents,\n"
    "or process command-line arguments.\n"
)


def _default_consent_path(cfg: AgentConfig) -> str:
    data_dir = os.path.dirname(os.path.abspath(cfg.credential_file))
    return os.path.join(data_dir, "monitoring_consent.json")


def has_recorded_consent(consent_file: str) -> bool:
    if not os.path.isfile(consent_file):
        return False
    try:
        with open(consent_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return bool(isinstance(data, dict) and data.get("consent_accepted") is True)
    except (OSError, ValueError):
        return False


def record_consent(consent_file: str) -> None:
    parent = os.path.dirname(os.path.abspath(consent_file))
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload = {
        "consent_accepted": True,
        "consent_version": "5.0",
        "accepted_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with open(consent_file, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def ensure_consent(accept_flag: bool, consent_file: str) -> bool:
    if has_recorded_consent(consent_file):
        return True
    print(CONSENT_DISCLOSURE)
    if accept_flag:
        record_consent(consent_file)
        return True
    try:
        resp = input("Type 'I AGREE' to confirm authorized monitoring consent: ").strip()
    except EOFError:
        return False
    if resp.upper() != "I AGREE":
        print("Monitoring consent declined. Exiting without capturing telemetry.")
        return False
    record_consent(consent_file)
    return True


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    accept_flag = "--accept-consent" in args
    cleaned = [a for a in args if a != "--accept-consent"]

    if cleaned and cleaned[0] == "consent-info":
        print(CONSENT_DISCLOSURE)
        return 0

    cfg = AgentConfig.from_env()
    consent_file = _default_consent_path(cfg)

    if cleaned and cleaned[0] == "status":
        store = DeviceCredentialStore(cfg.credential_file)
        summary = store.redacted_summary()
        summary["consent_recorded"] = has_recorded_consent(consent_file)
        summary["cloud_sync_enabled"] = cfg.cloud_sync_enabled
        print(json.dumps(summary, indent=2))
        return 0

    if not ensure_consent(accept_flag=accept_flag, consent_file=consent_file):
        return 1

    if cleaned and cleaned[0] == "run":
        return agent_runner_main(cleaned[1:])

    return agent_runner_main(cleaned)


if __name__ == "__main__":
    raise SystemExit(main())
