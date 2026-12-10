import os
from typing import Optional

try:  # Windows
    import msvcrt  # type: ignore

    _HAS_MSVCRT = True
except ImportError:  # POSIX
    msvcrt = None  # type: ignore
    _HAS_MSVCRT = False

try:
    import fcntl  # type: ignore

    _HAS_FCNTL = True
except ImportError:
    fcntl = None  # type: ignore
    _HAS_FCNTL = False


class AgentAlreadyRunningError(RuntimeError):
    """Raised when another agent process already owns the same local vault."""


class AgentInstanceLock:
    """
    OS-level exclusive advisory lock so only one monitoring agent can write to a given
    SQLite vault at a time.

    Two concurrent agents sharing one vault produced overlapping telemetry windows,
    near-duplicate samples and double-counted cloud batches. The lock is released
    automatically by the OS if the process dies, so a crash never leaves a stale lock.
    """

    def __init__(self, lock_path: str) -> None:
        self.lock_path = lock_path
        self._fh: Optional[object] = None

    @property
    def held(self) -> bool:
        return self._fh is not None

    def acquire(self) -> bool:
        if self._fh is not None:
            return True
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        fh = open(self.lock_path, "a+b")
        try:
            if _HAS_MSVCRT:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[union-attr]
            elif _HAS_FCNTL:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[union-attr]
        except OSError:
            fh.close()
            return False
        self._fh = fh
        try:
            fh.seek(1)
            fh.truncate(1)
            fh.write(str(os.getpid()).encode("ascii"))
            fh.flush()
        except OSError:
            pass
        return True

    def release(self) -> None:
        fh = self._fh
        if fh is None:
            return
        try:
            if _HAS_MSVCRT:
                fh.seek(0)  # type: ignore[attr-defined]
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[union-attr,attr-defined]
            elif _HAS_FCNTL:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)  # type: ignore[union-attr,attr-defined]
        except OSError:
            pass
        finally:
            try:
                fh.close()  # type: ignore[attr-defined]
            except OSError:
                pass
            self._fh = None

    def __enter__(self) -> "AgentInstanceLock":
        if not self.acquire():
            raise AgentAlreadyRunningError(
                f"Another Digital Black Box agent is already using this vault ({self.lock_path})."
            )
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()
