"""Background search of this PC for files the EDR has blocked.

The scan loop looks at new files in a few folders. A hash that is blocked later,
or that the operator put on the blocklist, can already be anywhere in a user's
profile. This thread reads every file there once, slowly, and remembers its
hash, so the next search only reads what changed.

It moves nothing itself: a match is handed to the scan loop, which quarantines.
"""
from __future__ import annotations

import hashlib
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

LOG = logging.getLogger("ia_endpoint_agent")
BLOCK = 1024 * 1024
# Cloud files that are not on this disk: reading one would download it.
NOT_HERE = 0x1000 | 0x40000 | 0x400000
BACKGROUND_BEGIN = 0x00010000               # THREAD_MODE_BACKGROUND_BEGIN


def _low_priority() -> None:
    """Let every other program have the processor and the disk first."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        kernel = ctypes.windll.kernel32
        kernel.GetCurrentThread.restype = ctypes.c_void_p
        kernel.SetThreadPriority(ctypes.c_void_p(kernel.GetCurrentThread()), BACKGROUND_BEGIN)
    except (AttributeError, OSError):
        LOG.debug("The search runs at normal priority", exc_info=True)


class Sweeper:
    def __init__(
        self, state: Any, roots: Callable[[], Iterable[Path]],
        excluded: Callable[[Path], bool], first: frozenset[str],
        found: Callable[[Path, str, int, int], None],
        max_bytes: int, every_seconds: float,
    ):
        """``state`` answers ``any_malicious``, ``verdict``, ``cached_hash`` and
        ``cache_hash``; ``first`` are the suffixes searched before all others."""
        self._state, self._roots, self._excluded = state, roots, excluded
        self._first, self._found = first, found
        self.max_bytes, self._every = max_bytes, every_seconds
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._run, name="daorcs-search", daemon=True)
        self.files = 0
        self.running = False

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread.is_alive():
            self._thread.join(timeout=10)

    def verdicts_changed(self) -> None:
        self._wake.set()

    def finished_at(self) -> float:
        """When the last complete search ended, by the clock of this PC."""
        return float(self._state.meta("searched_at") or 0)

    def knew(self, decided_at: float) -> bool:
        """Whether a complete search already looked for a verdict of that time."""
        return float(self._state.meta("searched_upto") or 0) >= decided_at

    def _run(self) -> None:
        _low_priority()
        while not self._stop.is_set():
            self._wake.clear()
            try:
                self.search()
            except Exception:  # noqa: BLE001 - the search must never stop the agent
                LOG.exception("The search for blocked files failed; trying again later")
            finally:
                self.running = False
            self._wake.wait(self._every)
            # Many verdicts arrive together; one search is enough for all of them.
            self._stop.wait(5)

    def search(self) -> bool:
        """Look at every file once. True when it got to the end."""
        if not self._state.any_malicious():
            return True
        # The time of the newest verdict, not of this clock: the clocks may differ.
        newest, self.files, self.running = self._state.newest_verdict(), 0, True
        for path, info in self._walk(likely=True):
            if not self._check(path, info):
                return False
        for path, info in self._walk(likely=False):
            if not self._check(path, info):
                return False
        self._state.set_meta("searched_upto", repr(newest))
        self._state.set_meta("searched_at", repr(time.time()))
        LOG.info("Searched %d files for blocked hashes", self.files)
        return True

    def _walk(self, likely: bool) -> Iterator[tuple[Path, os.stat_result]]:
        seen: set[str] = set()
        for root in self._roots():
            for current, dirs, names in os.walk(root, followlinks=False):
                folder = Path(current)
                if self._stop.is_set():
                    return
                key = str(folder).lower()
                if key in seen or self._excluded(folder):
                    dirs[:] = []
                    continue
                seen.add(key)
                for name in names:
                    if (os.path.splitext(name)[1].lower() in self._first) != likely:
                        continue
                    path = folder / name
                    try:
                        info = path.lstat()
                    except OSError:
                        continue
                    if 0 < info.st_size <= self.max_bytes and not (
                            getattr(info, "st_file_attributes", 0) & NOT_HERE) \
                            and not path.is_symlink():
                        yield path, info

    def _check(self, path: Path, info: os.stat_result) -> bool:
        if self._stop.is_set():
            return False
        self.files += 1
        sha256 = self.hash(path, info)
        if sha256 and self._state.verdict(sha256) == "malicious":
            self._found(path, sha256, info.st_size, info.st_mtime_ns)
        return True

    def hash(self, path: Path, info: os.stat_result) -> str | None:
        known = self._state.cached_hash(path, info.st_size, info.st_mtime_ns)
        if known:
            return known
        digest = hashlib.sha256()
        try:
            with path.open("rb") as stream:
                while True:
                    began = time.monotonic()
                    block = stream.read(BLOCK)
                    if not block:
                        break
                    digest.update(block)
                    # Rest as long as it worked, so it never uses more than half a disk.
                    if self._stop.wait(min(0.5, time.monotonic() - began)):
                        return None
            after = path.stat()
        except OSError:
            return None                     # in use or not allowed; the next search tries again
        if (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            return None
        self._state.cache_hash(path, info.st_size, info.st_mtime_ns, digest.hexdigest())
        return digest.hexdigest()
