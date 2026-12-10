import hashlib
import json
import os
import platform
import socket
import time
import uuid
from typing import Any, Dict, Optional

import database


def _hash_hostname(hostname: str) -> str:
    """One-way truncated SHA-256 hash so raw hostnames (potentially containing PII) are never persisted."""
    digest = hashlib.sha256((hostname or "unknown").encode("utf-8")).hexdigest()
    return digest[:16]


class DeviceIdentityManager:
    """
    Creates and persists a unique, privacy-safe device identifier across restarts.
    Never captures usernames, IP addresses, credentials, or sensitive personal data.
    """

    def __init__(self, identity_file: str, db_path: Optional[str] = None) -> None:
        self.identity_file = identity_file
        self.db_path = db_path

    def load_or_create(self) -> Dict[str, Any]:
        record: Optional[Dict[str, Any]] = None
        if os.path.exists(self.identity_file):
            try:
                with open(self.identity_file, "r", encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict) and loaded.get("device_id"):
                    record = loaded
            except (OSError, ValueError):
                record = None

        now = time.time()
        if record is None:
            device_id = f"bb-{uuid.uuid4()}"
            first_seen = now
        else:
            device_id = str(record["device_id"])
            first_seen = float(record.get("first_seen", now))

        identity: Dict[str, Any] = {
            "device_id": device_id,
            "hostname_hash": _hash_hostname(socket.gethostname()),
            "os_family": platform.system() or "unknown",
            "os_release": platform.release() or "unknown",
            "architecture": platform.machine() or "unknown",
            "cpu_count": int(os.cpu_count() or 1),
            "first_seen": first_seen,
        }

        self._persist_file(identity)
        if self.db_path is not None:
            database.upsert_device(identity, db_path=self.db_path)
        return identity

    def _persist_file(self, identity: Dict[str, Any]) -> None:
        parent = os.path.dirname(os.path.abspath(self.identity_file))
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp_path = f"{self.identity_file}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(identity, fh, indent=2, sort_keys=True)
        os.replace(tmp_path, self.identity_file)
