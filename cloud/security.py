"""
Phase 5 Production Security, Rate Limiting, Secret Validation, & Clean Agent Bundling.

Provides:
- Fail-closed FLASK_SECRET_KEY validation for `APP_MODE=cloud_public`.
- Sliding-window thread-safe in-memory rate limiting for auth and pairing routes.
- Strict open-redirect URL validation.
- Clean, allowlisted, secret-free Windows Monitoring Agent bundle builder (ZIP + SHA-256).
"""

from collections import deque
import hashlib
import io
import os
import secrets
import threading
import time
from typing import Deque, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import zipfile

# Reject known weak / placeholder strings in public cloud mode
_FORBIDDEN_SECRET_PATTERNS = (
    "replace_with",
    "changeme",
    "dev-secret",
    "secret-key",
    "your_secret",
)

# One-way SHA-256 fingerprints of previously exposed example keys (never store raw literals)
_FORBIDDEN_SECRET_SHA256_FINGERPRINTS = frozenset(
    {
        "afaf6fbc70fdb515f20a2128c875c36916ee93e33a29da27eb4daee0f942e885",
    }
)

# Strict allowlist of files included in the downloadable Windows monitoring agent bundle.
# NEVER includes .env, *.db, data/, device_credentials.json, tests/, or private reports.
WINDOWS_AGENT_BUNDLE_FILES: Tuple[Tuple[str, str], ...] = (
    ("database.py", "agent_src/database.py"),
    ("agent/__init__.py", "agent_src/agent/__init__.py"),
    ("agent/__main__.py", "agent_src/agent/__main__.py"),
    ("agent/aggregator.py", "agent_src/agent/aggregator.py"),
    ("agent/buffer.py", "agent_src/agent/buffer.py"),
    ("agent/collector.py", "agent_src/agent/collector.py"),
    ("agent/config.py", "agent_src/agent/config.py"),
    ("agent/credentials.py", "agent_src/agent/credentials.py"),
    ("agent/detector.py", "agent_src/agent/detector.py"),
    ("agent/identity.py", "agent_src/agent/identity.py"),
    ("agent/instance_lock.py", "agent_src/agent/instance_lock.py"),
    ("agent/runner.py", "agent_src/agent/runner.py"),
    ("agent/sync_buffer.py", "agent_src/agent/sync_buffer.py"),
    ("agent/sync_worker.py", "agent_src/agent/sync_worker.py"),
    ("cloud/__init__.py", "agent_src/cloud/__init__.py"),
    ("cloud/config.py", "agent_src/cloud/config.py"),
    ("cloud/supabase_client.py", "agent_src/cloud/supabase_client.py"),
    ("installer/windows/install_agent.ps1", "install_agent.ps1"),
    ("installer/windows/uninstall_agent.ps1", "uninstall_agent.ps1"),
    ("installer/windows/agent_launcher.py", "agent_src/agent_launcher.py"),
    ("installer/windows/build_agent_exe.ps1", "packaging/build_agent_exe.ps1"),
    ("installer/windows/digital_black_box_agent.spec", "packaging/digital_black_box_agent.spec"),
    ("installer/windows/README_WINDOWS_AGENT.txt", "README_WINDOWS_AGENT.txt"),
)

_AGENT_REQUIREMENTS_TXT = (
    "# Digital Black Box — Standalone Windows Monitoring Agent Dependencies\n"
    "psutil>=5.9.0\n"
    "python-dotenv>=1.0.0\n"
)


def resolve_flask_secret_key(
    raw_secret: Optional[str],
    is_public_cloud: bool,
) -> str:
    """
    Validates FLASK_SECRET_KEY.
    - In `cloud_public` mode: FAILS CLOSED (raises RuntimeError) if missing, shorter
      than 32 characters, or matching a known placeholder/exposed example key.
    - In `local` mode: generates a per-process ephemeral 64-hex secret when unset.
    """
    candidate = (raw_secret or "").strip()
    lower = candidate.lower()
    fingerprint = hashlib.sha256(lower.encode("utf-8")).hexdigest() if lower else ""
    is_placeholder = (
        not candidate
        or len(candidate) < 32
        or any(bad in lower for bad in _FORBIDDEN_SECRET_PATTERNS)
        or fingerprint in _FORBIDDEN_SECRET_SHA256_FINGERPRINTS
    )
    if is_public_cloud:
        if is_placeholder:
            raise RuntimeError(
                "FLASK_SECRET_KEY must be set to a strong unique secret (>= 32 characters, "
                "not a placeholder or example value) when APP_MODE=cloud_public."
            )
        return candidate

    if is_placeholder:
        return secrets.token_hex(32)
    return candidate


def is_safe_relative_redirect(target: Optional[str]) -> bool:
    """Allows strictly relative same-origin paths (blocks //evil.com, /\\evil, schemes, CRLF)."""
    if not target:
        return False
    val = str(target).strip()
    if not val.startswith("/") or val.startswith("//") or val.startswith("/\\"):
        return False
    if "\\" in val or "\r" in val or "\n" in val:
        return False
    parsed = urlparse(val)
    return parsed.scheme == "" and parsed.netloc == ""


class SlidingWindowRateLimiter:
    """
    Lightweight thread-safe sliding-window rate limiter keyed by (bucket, client_key).
    Bounded memory (evicts stale keys when exceeding max_keys) suitable for Free-tier WSGI.
    """

    def __init__(self, enabled: bool = True, max_keys: int = 10000) -> None:
        self.enabled = bool(enabled)
        self.max_keys = max(100, int(max_keys))
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}

    def check(
        self,
        bucket: str,
        client_key: str,
        limit: int,
        window_seconds: int = 60,
        now_ts: Optional[float] = None,
    ) -> Tuple[bool, int]:
        """
        Returns (allowed, retry_after_seconds).
        """
        if not self.enabled:
            return True, 0
        now = float(now_ts) if now_ts is not None else time.monotonic()
        cutoff = now - max(1, int(window_seconds))
        key = f"{bucket}:{client_key}"
        with self._lock:
            if len(self._hits) >= self.max_keys and key not in self._hits:
                # Evict stale entries first
                stale = [k for k, dq in self._hits.items() if not dq or dq[-1] < cutoff]
                for k in stale:
                    del self._hits[k]
                if len(self._hits) >= self.max_keys:
                    self._hits.clear()

            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()

            if len(dq) >= max(1, int(limit)):
                retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
                return False, retry_after

            dq.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def build_windows_agent_bundle(
    project_root: Optional[str] = None,
) -> Tuple[bytes, str, List[str]]:
    """
    Assembles a deterministic, strictly allowlisted, secret-free ZIP archive of the
    Digital Black Box Windows monitoring agent and PowerShell installer/uninstaller.

    Returns (zip_bytes, sha256_hex, included_archive_paths).
    Never reads or embeds `.env`, `blackbox.db`, `data/`, `device_credentials.json`,
    or any user-specific incident reports.
    """
    root = project_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    buf = io.BytesIO()
    included: List[str] = []
    fixed_dt = (2026, 12, 10, 0, 0, 0)

    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src_rel, arc_rel in WINDOWS_AGENT_BUNDLE_FILES:
            src_abs = os.path.normpath(os.path.join(root, *src_rel.split("/")))
            # Extra defense-in-depth against path traversal or private filenames
            if not src_abs.startswith(os.path.normpath(root)):
                continue
            if not os.path.isfile(src_abs):
                continue
            with open(src_abs, "rb") as fh:
                data = fh.read()
            zi = zipfile.ZipInfo(filename=arc_rel, date_time=fixed_dt)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, data)
            included.append(arc_rel)

        # Include minimal standalone agent requirements.txt (no Flask/web server deps needed)
        req_zi = zipfile.ZipInfo(filename="agent_src/requirements-agent.txt", date_time=fixed_dt)
        req_zi.compress_type = zipfile.ZIP_DEFLATED
        req_zi.external_attr = 0o644 << 16
        zf.writestr(req_zi, _AGENT_REQUIREMENTS_TXT.encode("utf-8"))
        included.append("agent_src/requirements-agent.txt")

    zip_bytes = buf.getvalue()
    sha256_hex = hashlib.sha256(zip_bytes).hexdigest()
    return zip_bytes, sha256_hex, included
