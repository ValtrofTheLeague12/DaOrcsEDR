"""One sandbox, one run: a lock the operating system drops when the holder dies."""
import os
from pathlib import Path


class RunLock:
    def __init__(self, evidence_root):
        self.path = Path(evidence_root) / ".sandbox.lock"
        self._file = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.path, "a+b")
        try:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            return False
        self._file = handle
        return True

    def release(self):
        if self._file is not None:
            self._file.close()          # closing drops the lock
            self._file = None

    def held_by_someone(self) -> bool:
        if not self.path.exists():
            return False
        if self.acquire():
            self.release()
            return False
        return True
