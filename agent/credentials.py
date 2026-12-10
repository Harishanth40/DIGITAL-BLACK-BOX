import json
import os
import stat
import subprocess
from typing import Any, Dict, Optional


def _apply_owner_only_permissions(path: str) -> None:
    """
    Applies owner-only file permissions (POSIX 0600; on Windows also restricts NTFS ACLs
    via `icacls` to the current user account on a best-effort non-fatal basis).
    """
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    if os.name == "nt":
        username = (os.environ.get("USERNAME") or "").strip()
        if username:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                subprocess.run(
                    [
                        "icacls",
                        path,
                        "/inheritance:r",
                        "/grant:r",
                        f"{username}:(R,W)",
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    check=False,
                    creationflags=creation_flags,
                )
            except (OSError, subprocess.SubprocessError):
                pass


class DeviceCredentialStore:
    """
    Securely persists paired cloud device credentials locally (excluded from Git).
    Applies restrictive owner-only file permissions where supported and never
    exposes raw secrets in status summaries or logs.
    """

    def __init__(self, credential_file: str) -> None:
        self.credential_file = credential_file

    def exists(self) -> bool:
        return os.path.isfile(self.credential_file)

    def load(self) -> Optional[Dict[str, Any]]:
        if not os.path.isfile(self.credential_file):
            return None
        try:
            with open(self.credential_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return None
            if not data.get("device_secret") or not data.get("ingest_url"):
                return None
            return data
        except (OSError, ValueError):
            return None

    def is_paired(self) -> bool:
        return self.load() is not None

    def save(self, credentials: Dict[str, Any]) -> Dict[str, Any]:
        record = {
            "cloud_device_uuid": str(credentials.get("device_uuid") or credentials.get("cloud_device_uuid") or ""),
            "agent_device_id": str(credentials.get("agent_device_id") or ""),
            "credential_id": str(credentials.get("credential_id") or ""),
            "key_prefix": str(credentials.get("key_prefix") or ""),
            "device_secret": str(credentials["device_secret"]),
            "ingest_url": str(credentials["ingest_url"]).strip().rstrip("/"),
            "paired_at": str(credentials.get("paired_at") or ""),
        }
        parent = os.path.dirname(os.path.abspath(self.credential_file))
        if parent:
            os.makedirs(parent, exist_ok=True)

        tmp_path = f"{self.credential_file}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, sort_keys=True)
        _apply_owner_only_permissions(tmp_path)
        os.replace(tmp_path, self.credential_file)
        _apply_owner_only_permissions(self.credential_file)
        return record

    def clear(self) -> bool:
        if os.path.isfile(self.credential_file):
            try:
                os.remove(self.credential_file)
                return True
            except OSError:
                return False
        return False

    def redacted_summary(self) -> Dict[str, Any]:
        creds = self.load()
        if not creds:
            return {
                "paired": False,
                "credential_file": os.path.basename(self.credential_file),
            }
        return {
            "paired": True,
            "cloud_device_uuid": creds.get("cloud_device_uuid", ""),
            "agent_device_id": creds.get("agent_device_id", ""),
            "credential_id": creds.get("credential_id", ""),
            "key_prefix": creds.get("key_prefix", ""),
            "ingest_url": creds.get("ingest_url", ""),
            "paired_at": creds.get("paired_at", ""),
        }
