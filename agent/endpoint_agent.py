from __future__ import annotations

import argparse
import getpass
import glob as glob_module
import hashlib
import json
import logging
import os
import platform
import shutil
import sqlite3
import subprocess
import stat as stat_module
import sys
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Iterator

from flask import Flask, jsonify, request

import download_triage as triage
import response
import sweep
import verdicts
import window

# ---------------------------------------------------------------------------
# Optional / required third-party imports
# ---------------------------------------------------------------------------

try:
    import psutil  # optional: process metrics for the heartbeat
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore[assignment]

try:
    import lief  # required: PE parsing
    LIEF_AVAILABLE = True
except ImportError:  # pragma: no cover
    lief = None  # type: ignore[assignment]
    LIEF_AVAILABLE = False

try:
    import magic  # optional: MIME pre-filter
    # Probe once so a missing libmagic DLL is surfaced here, not per file.
    try:
        _magic_probe = magic.Magic(mime=True)
        _magic_probe.from_buffer(b"MZ")
        _MAGIC_AVAILABLE = True
    except Exception:  # noqa: BLE001
        _MAGIC_AVAILABLE = False
        magic = None  # type: ignore[assignment]
except (ImportError, OSError):  # pragma: no cover
    magic = None  # type: ignore[assignment]
    _MAGIC_AVAILABLE = False

# Per-thread Magic handles: creating one Magic per call is slow, and libmagic
# cookies are not meant to be shared across threads.
_magic_local = threading.local()


def _magic_handle() -> "magic.Magic":
    handle = getattr(_magic_local, "handle", None)
    if handle is None:
        handle = magic.Magic(mime=True)
        _magic_local.handle = handle
    return handle


VERSION = "0.13.0"
LOG_DIR_ENV = "DAORCS_LOG_DIR"
PROGRAM_DATA = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData"))
DEFAULT_API_HOST = "127.0.0.1"
DEFAULT_API_PORT = 8787

DEFAULT_SCAN_WORKERS = 8
DEFAULT_DIR_WORKERS = 4
MAX_SCAN_WORKERS = 64
MAX_DIR_WORKERS = 16
MAX_CHUNK_BYTES = 256 * 1024
DEFAULT_FLUSH_TIMEOUT = 300.0
# A browser's temporary name is skipped while the download is still moving.
# After this long without a write it is scanned like any file: otherwise
# naming a sample "x.part" would be enough to never be looked at.
DEFAULT_PARTIAL_GRACE = 120.0
DEFAULT_ALERT_MIN_SCORE = 40
DEFAULT_SEARCH_PATHS = ("%SYSTEMDRIVE%\\Users",)
DEFAULT_SEARCH_MB = 200
MAX_OTHER_BYTES = 100 * 1024 * 1024
DEFAULT_SEARCH_HOURS = 12
QUARANTINE_ATTEMPTS = 120
RELEASE_ATTEMPTS = 120
STATUS_SECONDS = 60
ISOLATION_CHECK_SECONDS = 300

# MIME types that indicate a Windows executable. libmagic reports the first
# two; the third is what some older builds emit for raw DOS stubs.
PE_MIME_TYPES = frozenset({
    "application/x-dosexec",
    "application/vnd.microsoft.portable-executable",
    "application/x-msdownload",
})

# Built-in excludes applied to every watch root. These are directories that
# either ACL-deny reads (System Volume Information, $Recycle.Bin), are hardlink
# farms full of duplicates (WinSxS), or are churn-heavy scratch space
# (Temp). Operators can add more via watch_excludes in agent.json.
BUILTIN_EXCLUDES: tuple[str, ...] = (
    r"C:\System Volume Information",
    r"C:\$Recycle.Bin",
    r"C:\Windows\WinSxS",
    r"C:\Windows\System32\DriverStore",
    r"C:\Windows\Installer",
    r"C:\Windows\CSC",
    r"C:\ProgramData\Microsoft\Windows Defender",
    r"C:\ProgramData\Package Cache",
)

LOG = logging.getLogger("ia_endpoint_agent")
DETECTIONS = logging.getLogger("ia_endpoint_agent.detections")


# ---------------------------------------------------------------------------
# Paths and defaults
# ---------------------------------------------------------------------------


def expand_path(value: str) -> Path:
    # pathlib has no equivalent of os.path.expandvars (needed for the
    # %PROGRAMDATA%-style tokens used in agent.json on Windows), so this
    # remains the one place we still need os.path. Path.expanduser() and
    # .resolve() replace the rest of the previous os.path chain.
    return Path(os.path.expandvars(value)).expanduser().resolve()


def default_log_dir() -> Path:
    override = os.environ.get(LOG_DIR_ENV)
    if override:
        return expand_path(override)
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "DaOrcs" / "Agent" / "logs"
    return Path.home() / "AppData" / "Roaming" / "DaOrcs" / "Agent" / "logs"


DEFAULT_CONFIG = PROGRAM_DATA / "DaOrcs" / "Agent" / "agent.json"
DEFAULT_STATE = PROGRAM_DATA / "DaOrcs" / "Agent" / "state.sqlite3"
DEFAULT_LOG = default_log_dir() / "agent.log"
DEFAULT_SERVICE_LOG = default_log_dir() / "service.log"
# Where detected samples are moved so they can no longer be executed.
NOTIFY_SECONDS = 15  # a message box closes by itself after this long
NOTIFY_GATHER_SECONDS = 0.5  # so one file's upload and block share a box
DEFAULT_QUARANTINE_DIR = PROGRAM_DATA / "DaOrcs" / "Agent" / "quarantine"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _current_username() -> str:
    """Best-effort current user name, cross-platform."""
    try:
        return getpass.getuser() or ""
    except (KeyError, OSError):
        return ""


def _normalise_for_compare(path: Path) -> str:
    # Windows paths are case-insensitive; string comparison is not. Lower-cased
    # string form is used for dedupe keys and exclude prefix matching.
    return str(path).lower().replace("/", "\\")


def _is_excluded(path: Path, excludes: tuple[str, ...]) -> bool:
    candidate = _normalise_for_compare(path)
    for exclude in excludes:
        if candidate == exclude or candidate.startswith(exclude + "\\"):
            return True
    return False


def _expand_excludes(raw_patterns: list[str]) -> tuple[str, ...]:
    """Expand exclude patterns (literal or glob) into a lower-cased tuple.

    Glob expansion is applied here so a single ``C:/Users/*/AppData/Local/Temp``
    exclude covers every profile without re-globbing during the walk.
    """
    result: dict[str, None] = {}
    for raw in list(BUILTIN_EXCLUDES) + list(raw_patterns):
        expanded = expand_path(raw)
        if glob_module.has_magic(str(expanded)):
            for match in glob_module.glob(str(expanded), recursive=True):
                result[_normalise_for_compare(Path(match))] = None
        else:
            result[_normalise_for_compare(expanded)] = None
    return tuple(sorted(result))


def expand_watch_pattern(raw: str) -> list[Path]:
    """Expand one watch entry, giving %USERPROFILE% its intended meaning.

    The agent is normally a LocalSystem service, whose own profile is
    System32\\config\\systemprofile. ``%USERPROFILE%\\Downloads`` therefore
    resolved to a folder nobody downloads to, and user downloads went
    unwatched. Under a service account the entry now means every user.
    """
    token = "%userprofile%"
    if token in raw.lower() and triage.running_as_service_account():
        start = raw.lower().index(token)
        rest = raw[start + len(token):]
        return [expand_path(raw[:start] + str(profile) + rest)
                for _sid, profile in triage.user_profiles()]
    return [expand_path(raw)]


def resolve_watch_patterns(patterns: list[str]) -> list[Path]:
    """Expand configured watch entries into concrete directories.

    Entries may be literal paths or glob patterns (e.g. ``C:/Users/*/``).
    Token expansion (%VAR%, ~) happens first via expand_path; if the result
    still contains glob metacharacters, glob.glob resolves it. The result is
    de-duplicated, sorted, and restricted to real, non-symlinked directories.
    """
    resolved: dict[str, Path] = {}
    for expanded in (item for raw in patterns for item in expand_watch_pattern(raw)):
        if not glob_module.has_magic(str(expanded)):
            if expanded.is_dir() and not expanded.is_symlink():
                resolved[_normalise_for_compare(expanded)] = expanded
            continue
        for match in glob_module.glob(str(expanded), recursive=True):
            candidate = Path(match)
            if candidate.is_dir() and not candidate.is_symlink():
                resolved[_normalise_for_compare(candidate)] = candidate
    return [resolved[key] for key in sorted(resolved)]


# ---------------------------------------------------------------------------
# PE detection: MIME pre-filter + LIEF authoritative parse
# ---------------------------------------------------------------------------


def mime_is_pe(path: Path) -> bool | None:
    """Return True/False for MIME classification, or None when unavailable.

    ``None`` means "libmagic could not answer" (missing DLL, unreadable file,
    libmagic error). The caller should then defer entirely to LIEF rather than
    treating the file as non-PE.
    """
    if not _MAGIC_AVAILABLE:
        return None
    try:
        mime = _magic_handle().from_file(str(path))
    except Exception:  # noqa: BLE001 - libmagic failures must not stop the scan
        LOG.debug("libmagic failed on %s", path, exc_info=True)
        return None
    if not isinstance(mime, str) or not mime:
        return None
    return mime in PE_MIME_TYPES


def is_pe_file(path: Path) -> bool:
    """Authoritative PE check via LIEF."""
    if not LIEF_AVAILABLE:
        raise RuntimeError("LIEF is not available; cannot analyse PE files")
    try:
        binary = lief.PE.parse(str(path))
    except Exception:  # noqa: BLE001 - LIEF raises on some malformed samples
        LOG.debug("LIEF failed to parse %s", path, exc_info=True)
        return False
    if binary is None:
        return False
    if not isinstance(binary, lief.PE.Binary):
        return False

    if not LOG.isEnabledFor(logging.DEBUG):
        return True
    for section in binary.sections:
        try:
            raw = bytes(section.content)
        except Exception:  # noqa: BLE001
            continue
        if not raw:
            continue
        LOG.debug(
            "PE section %s sha256=%s",
            getattr(section, "name", "?"),
            hashlib.sha256(raw).hexdigest(),
        )
    return True


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


def _validate_watch_entries(watch_dirs: list[Any]) -> list[str]:
    """Validate watch_dirs entries. Each entry is a string (pattern or path)
    or an object {"path": str, "stable_seconds": number}."""
    if not isinstance(watch_dirs, list) or not watch_dirs:
        raise ValueError("watch_dirs must be a non-empty list")
    normalised: list[str] = []
    for entry in watch_dirs:
        if isinstance(entry, str):
            if not entry.strip():
                raise ValueError("Every watch_dirs entry must be non-empty")
            normalised.append(entry)
            continue
        if isinstance(entry, dict):
            path = entry.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ValueError("watch_dirs entries must have a non-empty 'path'")
            stable = entry.get("stable_seconds", 0)
            if (not isinstance(stable, (int, float)) or isinstance(stable, bool)
                    or stable < 0):
                raise ValueError(
                    f"watch_dirs.stable_seconds must be >= 0 for {path!r}"
                )
            normalised.append(path)
            continue
        raise ValueError(
            "watch_dirs entries must be strings or {'path': ...} objects"
        )
    return normalised


def load_config(path: Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read agent configuration {path}: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError("Agent configuration must be a JSON object")

    watch_dirs = config.get("watch_dirs")
    _validate_watch_entries(watch_dirs)

    excludes = config.get("watch_excludes", [])
    if excludes is None:
        excludes = []
    if not isinstance(excludes, list) or any(
        not isinstance(item, str) or not item.strip() for item in excludes
    ):
        raise ValueError("watch_excludes must be a list of non-empty strings")

    kafka = config.get("kafka")
    if not isinstance(kafka, dict):
        raise ValueError("kafka must be a configuration object")
    if not isinstance(kafka.get("bootstrap_servers"), str) or not kafka[
        "bootstrap_servers"
    ].strip():
        raise ValueError("kafka.bootstrap_servers must be configured")
    if not isinstance(kafka.get("topic"), str) or not kafka["topic"].strip():
        raise ValueError("kafka.topic must be configured")

    interval = config.get("scan_interval_seconds", 5)
    if not isinstance(interval, (int, float)) or isinstance(interval, bool) or interval < 1:
        raise ValueError("scan_interval_seconds must be at least 1")
    stable = config.get("stable_seconds", 2)
    if not isinstance(stable, (int, float)) or isinstance(stable, bool) or stable < 0:
        raise ValueError("stable_seconds cannot be negative")
    chunk_bytes = config.get("chunk_bytes", MAX_CHUNK_BYTES)
    if (not isinstance(chunk_bytes, int) or isinstance(chunk_bytes, bool)
            or not 1 <= chunk_bytes <= MAX_CHUNK_BYTES):
        raise ValueError(f"chunk_bytes must be between 1 and {MAX_CHUNK_BYTES}")

    scan_workers = config.get("scan_workers", DEFAULT_SCAN_WORKERS)
    if (not isinstance(scan_workers, int) or isinstance(scan_workers, bool)
            or not 1 <= scan_workers <= MAX_SCAN_WORKERS):
        raise ValueError(f"scan_workers must be between 1 and {MAX_SCAN_WORKERS}")
    dir_workers = config.get("dir_workers", DEFAULT_DIR_WORKERS)
    if (not isinstance(dir_workers, int) or isinstance(dir_workers, bool)
            or not 1 <= dir_workers <= MAX_DIR_WORKERS):
        raise ValueError(f"dir_workers must be between 1 and {MAX_DIR_WORKERS}")

    mime_prefilter = config.get("mime_prefilter", True)
    if not isinstance(mime_prefilter, bool):
        raise ValueError("mime_prefilter must be true or false")

    flush_timeout = config.get(
        "flush_timeout_seconds",
        kafka.get("flush_timeout_seconds", DEFAULT_FLUSH_TIMEOUT),
    )
    if (not isinstance(flush_timeout, (int, float)) or isinstance(flush_timeout, bool)
            or flush_timeout < 1):
        raise ValueError("flush_timeout_seconds must be a positive number")

    downloads = config.get("downloads", {})
    if not isinstance(downloads, dict):
        raise ValueError("downloads must be a configuration object")
    if not isinstance(downloads.get("enabled", False), bool):
        raise ValueError("downloads.enabled must be true or false")
    quarantine = config.get("quarantine", {})
    if not isinstance(quarantine, dict):
        raise ValueError("quarantine must be a configuration object")
    for label, value in (
        ("downloads.alert_min_score",
         downloads.get("alert_min_score", DEFAULT_ALERT_MIN_SCORE)),
        ("quarantine.min_score", quarantine.get("min_score", 0)),
    ):
        if (not isinstance(value, int) or isinstance(value, bool)
                or not 0 <= value <= 100):
            raise ValueError(f"{label} must be between 0 and 100")
    grace = downloads.get("partial_grace_seconds", DEFAULT_PARTIAL_GRACE)
    if not isinstance(grace, (int, float)) or isinstance(grace, bool) or grace < 0:
        raise ValueError("downloads.partial_grace_seconds cannot be negative")

    if not isinstance(downloads.get("send_files", False), bool):
        raise ValueError("downloads.send_files must be true or false")

    block = config.get("blocklist", {})
    if not isinstance(block, dict):
        raise ValueError("blocklist must be a configuration object")
    if not isinstance(block.get("enabled", True), bool):
        raise ValueError("blocklist.enabled must be true or false")
    paths = block.get("paths", list(DEFAULT_SEARCH_PATHS))
    if not isinstance(paths, list) or any(
            not isinstance(item, str) or not item.strip() for item in paths):
        raise ValueError("blocklist.paths must be a list of folders")
    for name, default in (("max_file_mb", DEFAULT_SEARCH_MB), ("every_hours", DEFAULT_SEARCH_HOURS)):
        value = block.get(name, default)
        if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
            raise ValueError(f"blocklist.{name} must be a positive number")

    verdict_cfg = config.get("verdicts", {})
    if not isinstance(verdict_cfg, dict):
        raise ValueError("verdicts must be a configuration object")
    for name in ("public_key", "topic"):
        if not isinstance(verdict_cfg.get(name, ""), str):
            raise ValueError(f"verdicts.{name} must be text")

    reply = config.get("response", {})
    if not isinstance(reply, dict):
        raise ValueError("response must be a configuration object")
    for name in ("watch_programs", "end_malicious", "commands"):
        if not isinstance(reply.get(name, True), bool):
            raise ValueError(f"response.{name} must be true or false")
    if not isinstance(reply.get("topic", ""), str):
        raise ValueError("response.topic must be text")

    shown = config.get("window", {})
    if not isinstance(shown, dict) or not isinstance(shown.get("enabled", True), bool) \
            or type(shown.get("port", 1)) is not int or not 1 <= shown.get("port", 1) <= 65535:
        raise ValueError('window must be {"enabled": true or false, "port": 1 to 65535}')
    api = config.get("api", {})
    if not isinstance(api, dict):
        raise ValueError("api must be a configuration object")
    if not isinstance(api.get("enabled", True), bool):
        raise ValueError("api.enabled must be true or false")
    api_host = api.get("host", DEFAULT_API_HOST)
    if not isinstance(api_host, str) or not api_host.strip():
        raise ValueError("api.host must be a non-empty address")
    api_port = api.get("port", DEFAULT_API_PORT)
    if (not isinstance(api_port, int) or isinstance(api_port, bool)
            or not 1 <= api_port <= 65535):
        raise ValueError("api.port must be between 1 and 65535")
    return config


def _watch_entries_with_stable(
    config: dict[str, Any],
) -> list[tuple[str, float]]:
    """Return (pattern, stable_seconds) for every configured entry.

    A bare string inherits the top-level stable_seconds; an object can override
    it per-entry.
    """
    default_stable = float(config.get("stable_seconds", 0))
    result: list[tuple[str, float]] = []
    for entry in config["watch_dirs"]:
        if isinstance(entry, str):
            result.append((entry, default_stable))
        else:
            result.append((entry["path"], float(entry.get("stable_seconds", default_stable))))
    return result


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


class SampleState:
    """Persist hashes already delivered, and cache PE verdicts.

    Uses WAL mode so multiple worker threads can read concurrently while one
    writer commits. Each thread gets its own read-only connection via
    threading.local; the write connection is shared under a lock.

    Also caches "this (path, size, mtime_ns) has already been delivered", so
    the hot scan path can short-circuit before doing any hashing or PE work.
    """

    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        self._write_lock = threading.Lock()
        self._local = threading.local()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=NORMAL")
        self._db.execute("PRAGMA temp_store=MEMORY")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sent_samples "
            "(sha256 TEXT PRIMARY KEY, sent_at TEXT NOT NULL)"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS pe_cache "
            "(path TEXT NOT NULL, size INTEGER NOT NULL, "
            "mtime_ns INTEGER NOT NULL, is_pe INTEGER NOT NULL, "
            "checked_at TEXT NOT NULL, PRIMARY KEY (path, size, mtime_ns))"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sent_files "
            "(path TEXT NOT NULL, size INTEGER NOT NULL, "
            "mtime_ns INTEGER NOT NULL, sha256 TEXT NOT NULL, "
            "sent_at TEXT NOT NULL, PRIMARY KEY (path, size, mtime_ns))"
        )
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_sent_files_sha ON sent_files(sha256)"
        )
        # Non-PE files already triaged, so an alert is raised once per version
        # of a file rather than on every scan and after every restart.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS triaged_files "
            "(path TEXT NOT NULL, size INTEGER NOT NULL, "
            "mtime_ns INTEGER NOT NULL, score INTEGER NOT NULL, "
            "PRIMARY KEY (path, size, mtime_ns))"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS verdicts "
            "(sha256 TEXT PRIMARY KEY, verdict TEXT NOT NULL, "
            "decided_at REAL NOT NULL, reason TEXT NOT NULL, "
            "run_id TEXT NOT NULL, applied INTEGER NOT NULL DEFAULT 0)"
        )
        # The hash of each file the background search has read.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS file_hashes "
            "(path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, "
            "sha256 TEXT NOT NULL)")
        # Where each blocked file came from, so a release can put it back.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS quarantined "
            "(stored_path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, "
            "original_path TEXT NOT NULL, quarantined_at TEXT NOT NULL)"
        )
        # Whether the EDR knows what became of a verdict (agents before 0.11 have no such column).
        if "reported" not in {row[1] for row in self._db.execute("PRAGMA table_info(verdicts)")}:
            self._db.execute("ALTER TABLE verdicts ADD COLUMN reported INTEGER NOT NULL DEFAULT 0")
        self._db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS commands (id TEXT PRIMARY KEY, done_at TEXT NOT NULL)")
        # checked_at holds ISO text. The cutoff used to be a number, which
        # SQLite compares as a smaller string, so nothing was ever pruned.
        self._db.execute(
            "DELETE FROM pe_cache WHERE checked_at < ?",
            ((datetime.now(timezone.utc) - timedelta(days=7)).isoformat(),),
        )
        self._db.commit()

    def _reader(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self._path, check_same_thread=False)
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA journal_mode=WAL")
            self._local.conn = conn
        return conn

    def contains(self, sha256: str) -> bool:
        return self._reader().execute(
            "SELECT 1 FROM sent_samples WHERE sha256 = ?", (sha256,)
        ).fetchone() is not None

    def already_sent(self, path: Path, size: int, mtime_ns: int) -> bool:
        """Fast path: skip a file whose (path,size,mtime) has been delivered."""
        return self._reader().execute(
            "SELECT 1 FROM sent_files "
            "WHERE path = ? AND size = ? AND mtime_ns = ?",
            (str(path), size, mtime_ns),
        ).fetchone() is not None

    def mark_sent(
        self, sha256: str, path: Path, size: int, mtime_ns: int,
    ) -> None:
        with self._write_lock:
            now = _utc_now()
            self._db.execute(
                "INSERT OR IGNORE INTO sent_samples (sha256, sent_at) VALUES (?, ?)",
                (sha256, now),
            )
            self._db.execute(
                "INSERT OR REPLACE INTO sent_files "
                "(path, size, mtime_ns, sha256, sent_at) VALUES (?, ?, ?, ?, ?)",
                (str(path), size, mtime_ns, sha256, now),
            )
            self._db.commit()

    def cached_is_pe(self, path: Path, size: int, mtime_ns: int) -> bool | None:
        row = self._reader().execute(
            "SELECT is_pe FROM pe_cache "
            "WHERE path = ? AND size = ? AND mtime_ns = ?",
            (str(path), size, mtime_ns),
        ).fetchone()
        return None if row is None else bool(row[0])

    def cache_pe_result(
        self, path: Path, size: int, mtime_ns: int, is_pe: bool
    ) -> None:
        with self._write_lock:
            self._db.execute(
                "INSERT OR REPLACE INTO pe_cache "
                "(path, size, mtime_ns, is_pe, checked_at) VALUES (?, ?, ?, ?, ?)",
                (str(path), size, mtime_ns, 1 if is_pe else 0, _utc_now()),
            )
            self._db.commit()

    def cached_hash(self, path: Path, size: int, mtime_ns: int) -> str | None:
        row = self._reader().execute(
            "SELECT sha256 FROM file_hashes WHERE path = ? AND size = ? AND mtime_ns = ?",
            (str(path), size, mtime_ns)).fetchone()
        return None if row is None else str(row[0])

    def cache_hash(self, path: Path, size: int, mtime_ns: int, sha256: str) -> None:
        with self._write_lock:
            self._db.execute("INSERT OR REPLACE INTO file_hashes VALUES (?, ?, ?, ?)",
                             (str(path), size, mtime_ns, sha256))
            self._db.commit()

    def store_verdict(self, item: dict[str, Any]) -> bool:
        """Keep a verdict if it is newer than the one on record.

        Old messages are read again after every restart and could be replayed
        on purpose, so only a later decision may replace an earlier one.
        """
        with self._write_lock:
            cursor = self._db.execute(
                "INSERT INTO verdicts (sha256, verdict, decided_at, reason, run_id) "
                "VALUES (:sha256, :verdict, :decided_at, :reason, :run_id) "
                "ON CONFLICT(sha256) DO UPDATE SET verdict = excluded.verdict, "
                "decided_at = excluded.decided_at, reason = excluded.reason, "
                "run_id = excluded.run_id, applied = 0, reported = 0 "
                "WHERE excluded.decided_at > verdicts.decided_at", item,
            )
            self._db.commit()
            return cursor.rowcount > 0

    def verdict(self, sha256: str) -> str | None:
        row = self._reader().execute(
            "SELECT verdict FROM verdicts WHERE sha256 = ?", (sha256,)).fetchone()
        return None if row is None else str(row[0])

    def pending_verdicts(self) -> list[dict[str, Any]]:
        names = ("sha256", "verdict", "decided_at", "reason", "run_id")
        return [dict(zip(names, row)) for row in self._reader().execute(
            f"SELECT {', '.join(names)} FROM verdicts WHERE applied = 0 "
            "ORDER BY decided_at")]

    def verdict_applied(self, item: dict[str, Any]) -> None:
        with self._write_lock:
            # A newer verdict may have arrived meanwhile; that one stays pending.
            self._db.execute(
                "UPDATE verdicts SET applied = 1 WHERE sha256 = ? AND decided_at = ?",
                (item["sha256"], item["decided_at"]))
            self._db.commit()

    def unreported_verdicts(self) -> list[dict[str, Any]]:
        return [dict(zip(("sha256", "verdict", "decided_at"), row)) for row in self._reader().execute(
            "SELECT sha256, verdict, decided_at FROM verdicts WHERE applied = 1 AND reported = 0")]

    def set_reported(self, sha256: str, decided_at: float | None, reported: bool) -> None:
        with self._write_lock:
            self._db.execute(
                "UPDATE verdicts SET reported = ? WHERE sha256 = ? "
                "AND (? IS NULL OR decided_at = ?)",
                (1 if reported else 0, sha256, decided_at, decided_at))
            self._db.commit()

    def any_malicious(self) -> bool:
        return self._reader().execute(
            "SELECT 1 FROM verdicts WHERE verdict = 'malicious' LIMIT 1").fetchone() is not None

    def newest_verdict(self) -> float:
        row = self._reader().execute("SELECT MAX(decided_at) FROM verdicts").fetchone()
        return float(row[0] or 0)

    def meta(self, name: str) -> str | None:
        row = self._reader().execute("SELECT value FROM meta WHERE name = ?", (name,)).fetchone()
        return None if row is None else str(row[0])

    def set_meta(self, name: str, value: str) -> None:
        with self._write_lock:
            self._db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (name, value))
            self._db.commit()

    def first_time(self, command_id: str) -> bool:
        """Remember a command. False when it was already carried out."""
        with self._write_lock:
            cursor = self._db.execute(
                "INSERT OR IGNORE INTO commands VALUES (?, ?)", (command_id, _utc_now()))
            self._db.commit()
            return cursor.rowcount > 0

    def agent_id(self) -> str:
        """A lasting id for this PC: host names repeat, and a cloned VM keeps its name.

        A clone also copies this database, but gets a new network card address,
        and then a new id. One card that was swapped among several changes nothing.
        """
        cards = _network_cards()
        known, old = self.meta("agent_id"), set((self.meta("cards") or "").split())
        if known is None or (cards and old and not cards & old):
            known = uuid.uuid4().hex
            self.set_meta("agent_id", known)
        if cards:
            self.set_meta("cards", " ".join(sorted(cards)))
        return known

    def sent_paths(self, sha256: str) -> list[Path]:
        return [Path(row[0]) for row in self._reader().execute(
            "SELECT DISTINCT path FROM sent_files WHERE sha256 = ?", (sha256,))]

    def record_quarantine(self, stored: Path, sha256: str, original: Path) -> None:
        with self._write_lock:
            self._db.execute(
                "INSERT OR REPLACE INTO quarantined VALUES (?, ?, ?, ?)",
                (str(stored), sha256, str(original), _utc_now()))
            self._db.commit()

    def quarantined(self, sha256: str) -> list[tuple[Path, Path]]:
        return [(Path(stored), Path(original)) for stored, original in
                self._reader().execute(
                    "SELECT stored_path, original_path FROM quarantined "
                    "WHERE sha256 = ? ORDER BY quarantined_at", (sha256,))]

    def forget_quarantine(self, stored: Path) -> None:
        with self._write_lock:
            self._db.execute(
                "DELETE FROM quarantined WHERE stored_path = ?", (str(stored),))
            self._db.commit()

    def already_triaged(self, path: Path, size: int, mtime_ns: int) -> bool:
        return self._reader().execute(
            "SELECT 1 FROM triaged_files "
            "WHERE path = ? AND size = ? AND mtime_ns = ?",
            (str(path), size, mtime_ns),
        ).fetchone() is not None

    def mark_triaged(
        self, path: Path, size: int, mtime_ns: int, score: int,
    ) -> None:
        with self._write_lock:
            self._db.execute(
                "INSERT OR REPLACE INTO triaged_files "
                "(path, size, mtime_ns, score) VALUES (?, ?, ?, ?)",
                (str(path), size, mtime_ns, score),
            )
            self._db.commit()

    def close(self) -> None:
        with self._write_lock:
            try:
                self._db.commit()
            finally:
                self._db.close()
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            conn.close()
            self._local.conn = None


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


def _network_cards() -> set[str]:
    if psutil is None:
        return set()
    try:
        return {item.address.lower() for items in psutil.net_if_addrs().values() for item in items
                if item.family == psutil.AF_LINK and item.address.strip("0-:")}
    except (OSError, AttributeError):
        return set()


class AgentHealth:
    def __init__(
        self,
        config: dict[str, Any],
        config_path: Path,
        service_mode: bool = False,
    ):
        self._lock = threading.Lock()
        self._started_monotonic = time.monotonic()
        self._started_at = _utc_now()
        self._config_path = str(config_path)
        self._service_mode = bool(service_mode)
        self._watch_patterns = [str(item) if isinstance(item, str)
                                else str(item["path"])
                                for item in config["watch_dirs"]]
        self._watch_dirs = [str(p) for p in resolve_watch_patterns(self._watch_patterns)]
        self._watch_excludes = _expand_excludes(
            config.get("watch_excludes", [])
        )
        self._brokers = str(config["kafka"]["bootstrap_servers"])
        self._topic = str(config["kafka"]["topic"])
        self._scan_interval = float(config.get("scan_interval_seconds", 5))
        self._detections_file = str(detections_path(config))
        self._scan_workers = int(config.get("scan_workers", DEFAULT_SCAN_WORKERS))
        self._dir_workers = int(config.get("dir_workers", DEFAULT_DIR_WORKERS))
        api = config.get("api") or {}
        self._api = {
            "enabled": bool(api.get("enabled", True)),
            "host": str(api.get("host", DEFAULT_API_HOST)),
            "port": int(api.get("port", DEFAULT_API_PORT)),
        }
        self._state = "starting"
        # Scan pause switch, driven by POST /api/v1/control. Set = paused:
        # the scan loop skips its next scan and parks here until cleared.
        # An Event (not a bare bool) lets the loop wait on it with a timeout,
        # so a stopped service never hangs in the barrier.
        self._pause_requested = threading.Event()
        self._last_scan_started_at: str | None = None
        self._last_scan_finished_at: str | None = None
        self._last_scan_seconds: float | None = None
        self._last_scan_file_count = 0
        self._samples_published = 0
        self._publish_errors = 0
        self._records_logged = 0
        self._download_alerts = 0
        self._downloads_enabled = bool((config.get("downloads") or {}).get("enabled", False))
        self._downloads_dirs: list[str] = []
        self._verdicts = {"listening": False, "released": 0, "blocked": 0,
                          "rejected": 0, "last_received_at": None}
        self._response = {"watching": False, "isolated": False, "alerts": 0, "commands": 0}
        self._last_sample: dict[str, Any] | None = None
        self._last_error: str | None = None
        self._last_error_at: str | None = None
        self._last_publish_ok: bool | None = None
        self._last_publish_at: str | None = None
        self._engines = {
            "lief": LIEF_AVAILABLE,
            "libmagic": _MAGIC_AVAILABLE,
            "psutil": psutil is not None,
        }

    def set_state(self, state: str) -> None:
        with self._lock:
            self._state = state

    def set_watch_dirs(
        self, paths: list[Path], downloads: list[Path] | None = None,
    ) -> None:
        with self._lock:
            self._watch_dirs = [str(p) for p in paths]
            if downloads is not None:
                self._downloads_dirs = [str(p) for p in downloads]

    def verdict_event(self, kind: str) -> None:
        """Count ``released``/``blocked``/``rejected``, or note ``received``."""
        with self._lock:
            if kind == "listening":
                self._verdicts["listening"] = True
            elif kind == "received":
                self._verdicts["last_received_at"] = _utc_now()
            else:
                self._verdicts[kind] += 1

    def response_state(self, **values: bool) -> None:
        with self._lock:
            self._response.update(values)

    def response_count(self, name: str) -> None:
        with self._lock:
            self._response[name] += 1

    def download_alert(self) -> None:
        with self._lock:
            self._download_alerts += 1
            self._records_logged += 1

    def scan_started(self) -> None:
        with self._lock:
            self._state = "scanning"
            self._last_scan_started_at = _utc_now()

    def scan_finished(self, seconds: float, file_count: int) -> None:
        with self._lock:
            self._state = "idle"
            self._last_scan_finished_at = _utc_now()
            self._last_scan_seconds = round(max(0.0, seconds), 3)
            self._last_scan_file_count = file_count

    def sample_published(self, name: str, sha256: str, size: int) -> None:
        with self._lock:
            stamp = _utc_now()
            self._samples_published += 1
            self._records_logged += 1
            self._last_sample = {
                "detected_at": stamp,
                "file_name": name,
                "file_size": size,
                "sha256": sha256,
            }
            self._last_publish_ok = True
            self._last_publish_at = stamp

    def publish_failed(self, error: str) -> None:
        with self._lock:
            self._publish_errors += 1
            self._last_publish_ok = False
            self._last_error = str(error)[:500]
            self._last_error_at = _utc_now()

    def record_error(self, error: str) -> None:
        with self._lock:
            self._last_error = str(error)[:500]
            self._last_error_at = _utc_now()

    # -- scan pause / resume (remote control endpoint) --------------------

    def pause_scans(self) -> None:
        """Stop scanning after the current scan finishes; keep serving API."""
        self._pause_requested.set()

    def resume_scans(self) -> None:
        self._pause_requested.clear()

    def is_paused(self) -> bool:
        return self._pause_requested.is_set()

    def pause_barrier(self, stop_event: threading.Event | None = None) -> None:
        """Block inside the scan loop while scans are paused.

        Called once per loop iteration before ``scan_once()``. Returns as soon
        as scans resume, or immediately when ``stop_event`` fires so a stopping
        service never waits on the barrier. While parked, the health state
        reads ``paused``; on resume it goes back to ``running``.
        """
        if not self._pause_requested.is_set():
            return
        with self._lock:
            if self._state != "paused":
                self._state = "paused"
        LOG.info("Scans paused; agent idle until resume is requested")
        while self._pause_requested.is_set():
            if stop_event is not None:
                if stop_event.wait(1.0):
                    return
            else:
                time.sleep(1.0)
        with self._lock:
            if self._state == "paused":
                self._state = "running"
        LOG.info("Scans resumed")

    def _status_locked(self) -> str:
        if self._state == "starting":
            return "starting"
        if self._last_publish_ok is False:
            return "degraded"
        return "ok"

    def _process_metrics(self) -> dict[str, Any]:
        if psutil is None:
            return {"available": False}
        try:
            proc = psutil.Process(os.getpid())
            with proc.oneshot():
                mem = proc.memory_info()
                cpu = proc.cpu_percent(interval=None)
                threads = proc.num_threads()
                create = proc.create_time()
                try:
                    handles = (
                        proc.num_handles() if os.name == "nt" else proc.num_fds()
                    )
                except (AttributeError, psutil.Error):
                    handles = None
            return {
                "available": True,
                "rss_bytes": mem.rss,
                "vms_bytes": mem.vms,
                "cpu_percent": round(cpu, 2),
                "threads": threads,
                "open_handles": handles,
                "create_time": datetime.fromtimestamp(
                    create, tz=timezone.utc
                ).isoformat(),
            }
        except Exception:  # noqa: BLE001 - metrics must never break health
            LOG.debug("psutil metrics failed", exc_info=True)
            return {"available": False}

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            uptime = time.monotonic() - self._started_monotonic
            payload = {
                "status": self._status_locked(),
                "agent": {
                    "name": "DaOrcsEndpointAgent",
                    "version": VERSION,
                    "host": platform.node(),
                    "platform": platform.platform(),
                    "pid": os.getpid(),
                    "service": self._service_mode,
                    "started_at": self._started_at,
                    "uptime_seconds": round(uptime, 1),
                    "state": self._state,
                    "scan_paused": self._pause_requested.is_set(),
                },
                "config": {
                    "path": self._config_path,
                    "watch_patterns": list(self._watch_patterns),
                    "watch_dirs": list(self._watch_dirs),
                    "watch_dirs_resolved": len(self._watch_dirs),
                    "watch_excludes": list(self._watch_excludes),
                    "scan_interval_seconds": self._scan_interval,
                    "scan_workers": self._scan_workers,
                    "dir_workers": self._dir_workers,
                },
                "engines": dict(self._engines),
                "kafka": {
                    "bootstrap_servers": self._brokers,
                    "topic": self._topic,
                    "last_publish_ok": self._last_publish_ok,
                    "last_publish_at": self._last_publish_at,
                },
                "counters": {
                    "samples_published": self._samples_published,
                    "publish_errors": self._publish_errors,
                    "records_logged": self._records_logged,
                    "download_alerts": self._download_alerts,
                },
                "verdicts": dict(self._verdicts),
                "response": dict(self._response),
                "downloads": {
                    "enabled": self._downloads_enabled,
                    "dirs": list(self._downloads_dirs),
                },
                "last_scan": {
                    "started_at": self._last_scan_started_at,
                    "finished_at": self._last_scan_finished_at,
                    "duration_seconds": self._last_scan_seconds,
                    "file_count": self._last_scan_file_count,
                },
                "last_sample": self._last_sample,
                "last_error": (
                    {"message": self._last_error, "at": self._last_error_at}
                    if self._last_error else None
                ),
                "detections": {"file": self._detections_file},
                "api": dict(self._api),
                "process": self._process_metrics(),
            }
        return payload


# ---------------------------------------------------------------------------
# Kafka publisher
# ---------------------------------------------------------------------------


class KafkaSamplePublisher:
    """Publish a sample-start marker, ordered chunks, then a completion marker.

    The scan loop flushes once per scan, not per sample, so librdkafka can
    batch across the whole scan. ``flush()`` is exposed for the caller.
    """

    def __init__(self, producer: Any, topic: str, chunk_bytes: int, agent_id: str | None = None):
        self.agent_id = agent_id
        self.producer = producer
        self.topic = topic
        self.chunk_bytes = chunk_bytes
        # Errors are kept per sample (message key = sha256) so one rejected
        # sample does not make the whole scan look undelivered.
        self._delivery_errors: dict[str, str] = {}
        self._errors_lock = threading.Lock()

    def _delivery_report(self, key: bytes, error: Any) -> None:
        if error is not None:
            with self._errors_lock:
                self._delivery_errors.setdefault(
                    key.decode("ascii", "replace"), str(error))

    def _produce(self, key: bytes, message: dict[str, Any]) -> None:
        encoded = json.dumps(message, separators=(",", ":")).encode("utf-8")
        while True:
            try:
                self.producer.produce(
                    self.topic, key=key, value=encoded,
                    callback=lambda error, _message: self._delivery_report(
                        key, error),
                )
                self.producer.poll(0)
                return
            except BufferError:
                self.producer.poll(0.5)

    def publish(
        self, path: Path, sha256: str, size: int,
        assessment: dict[str, Any] | None = None,
    ) -> None:
        key = sha256.encode("ascii")
        initial_stat = path.stat()
        chunk_total = (size + self.chunk_bytes - 1) // self.chunk_bytes
        metadata = {
            "sha256": sha256,
            "file_name": path.name,
            "file_size": size,
            "chunk_total": chunk_total,
            "host": platform.node(),
            "username": _current_username(),
            "detected_at": _utc_now(),
            "agent_version": VERSION,
        }
        if self.agent_id:
            metadata["agent_id"] = self.agent_id
        if assessment is not None:
            metadata["assessment"] = assessment

        self._produce(key, {"event": "sample_start", **metadata})
        bytes_read = 0
        with path.open("rb") as sample:
            for chunk_num in range(chunk_total):
                data = sample.read(self.chunk_bytes)
                if not data:
                    raise OSError(f"Sample changed while reading: {path}")
                bytes_read += len(data)
                self._produce(key, {
                    "event": "sample_chunk",
                    "sha256": sha256,
                    "chunk_num": chunk_num,
                    "chunk_total": chunk_total,
                    "chunk_data": data.hex(),
                })
        final_stat = path.stat()
        if (bytes_read != size
                or final_stat.st_size != initial_stat.st_size
                or final_stat.st_mtime_ns != initial_stat.st_mtime_ns):
            raise OSError(f"Sample changed while publishing: {path}")
        self._produce(key, {
            "event": "sample_complete",
            "sha256": sha256,
            "chunk_total": chunk_total,
        })

    def flush(self, timeout: float) -> dict[str, str]:
        """Wait for delivery; return {sha256: error} for samples that failed."""
        if self.producer.flush(timeout):
            # These samples are published again on the next scan. Drop what is
            # still queued, or an outage would stack up a copy per scan.
            purge = getattr(self.producer, "purge", None)
            if purge is not None:
                purge(in_queue=True, in_flight=False)
                self.producer.poll(0)
            with self._errors_lock:
                self._delivery_errors.clear()
            raise TimeoutError(f"Timed out waiting for Kafka delivery ({timeout}s)")
        with self._errors_lock:
            errors, self._delivery_errors = self._delivery_errors, {}
        return errors


# ---------------------------------------------------------------------------
# Agent (multi-threaded, streaming walker)
# ---------------------------------------------------------------------------


class EndpointAgent:
    def __init__(
        self,
        config: dict[str, Any],
        producer: Any,
        state_path: Path,
        health: AgentHealth | None = None,
    ):
        self._watch_entries = _watch_entries_with_stable(config)
        self._watch_patterns = [pattern for pattern, _ in self._watch_entries]
        # Filled by _resolve_roots(): concrete folder -> settle time.
        self._root_stable: dict[str, float] = {}
        downloads = config.get("downloads") or {}
        self.downloads_enabled = bool(downloads.get("enabled", False))
        self.alert_min_score = int(
            downloads.get("alert_min_score", DEFAULT_ALERT_MIN_SCORE))
        self.partial_grace = float(
            downloads.get("partial_grace_seconds", DEFAULT_PARTIAL_GRACE))
        self._download_roots: tuple[str, ...] = ()
        self.scan_interval = float(config.get("scan_interval_seconds", 5))
        self.stable_seconds = float(config.get("stable_seconds", 0))
        self.state = SampleState(state_path)
        self.agent_id = self.state.agent_id()
        self.publisher = KafkaSamplePublisher(
            producer,
            config["kafka"]["topic"],
            config.get("chunk_bytes", MAX_CHUNK_BYTES),
            self.agent_id,
        )
        reply = config.get("response") or {}
        self.end_malicious = bool(reply.get("end_malicious", True))
        self.watcher = response.ProcessWatcher(
            self.state.verdict, self.state.any_malicious, self._process_alert,
            self._malicious_ran, self.end_malicious,
        ) if reply.get("watch_programs", True) else None
        block = config.get("blocklist") or {}
        self._search_paths = list(block.get("paths", DEFAULT_SEARCH_PATHS))
        self.searcher = sweep.Sweeper(
            self.state, self._search_roots, lambda p: _is_excluded(p, self.excludes),
            triage.SEARCH_FIRST, self._found_blocked,
            int(block.get("max_file_mb", DEFAULT_SEARCH_MB) * 1024 * 1024),
            float(block.get("every_hours", DEFAULT_SEARCH_HOURS)) * 3600,
        ) if block.get("enabled", True) else None
        self.send_files = bool(downloads.get("send_files", False))
        self._brokers = str(config["kafka"].get("bootstrap_servers") or "")
        self._isolated = False
        self._reporter_stop = threading.Event()
        self._reporter: threading.Thread | None = None
        self.health = health
        self.watch_dirs = self._resolve_roots()
        self.scan_workers = int(config.get("scan_workers", DEFAULT_SCAN_WORKERS))
        self.dir_workers = int(config.get("dir_workers", DEFAULT_DIR_WORKERS))
        self.mime_prefilter = bool(config.get("mime_prefilter", True)) and _MAGIC_AVAILABLE
        self.flush_timeout = float(
            config.get(
                "flush_timeout_seconds",
                config["kafka"].get("flush_timeout_seconds", DEFAULT_FLUSH_TIMEOUT),
            )
        )
        self.excludes = _expand_excludes(config.get("watch_excludes", []))
        self._flush_lock = threading.Lock()

        # Quarantine runs after a confirmed Kafka flush, never inside the
        # worker: the bytes are still buffered until then, and moving the file
        # first would strand a sample that was never actually delivered.
        quarantine = config.get("quarantine") or {}
        self.quarantine_enabled = bool(quarantine.get("enabled", True))
        # 0 keeps the original policy: every captured PE is blocked.
        self.quarantine_min_score = int(quarantine.get("min_score", 0))
        self.quarantine_dir = expand_path(
            str(quarantine.get("dir") or DEFAULT_QUARANTINE_DIR)
        )
        # A watch root that contains the quarantine would otherwise find each
        # blocked sample again, forever.
        self.excludes += (_normalise_for_compare(self.quarantine_dir),)
        notify_cfg = config.get("notify") or {}
        self.notify_enabled = bool(notify_cfg.get("enabled", True))
        self._notifier = Notifier()
        self._pending_lock = threading.Lock()
        self._pending_delivery: list[_Published] = []
        # (path, sha256, attempts): a sample that is running cannot be moved,
        # so it is retried on later scans instead of being given up on.
        self._pending_quarantine: list[tuple[Path, str, int]] = []
        self._claimed: set[str] = set()
        self._release_failures: dict[str, int] = {}
        self._recorded: set[str] = set()

    def close(self) -> None:
        self.stop_background()
        self.state.close()

    # -- reports to the EDR ------------------------------------------------

    def tell(self, event: str, on_delivered: Any = None, **fields: Any) -> None:
        """Send one small message to the EDR. Never blocks and never raises."""
        message = {"event": event, "agent_id": self.agent_id, "host": platform.node(),
                   "agent_version": VERSION, **fields}

        def done(error: Any, _message: Any) -> None:
            if error is None and on_delivered is not None:
                on_delivered()
        try:
            self.publisher.producer.produce(
                self.publisher.topic, key=self.agent_id.encode("ascii"),
                value=json.dumps(message, separators=(",", ":")).encode("utf-8"), callback=done)
            self.publisher.producer.poll(0)
        except Exception as exc:  # noqa: BLE001 - BufferError, KafkaException
            LOG.warning("Could not report %s to the EDR: %s", event, exc)

    def start_background(self) -> None:
        if self.watcher is not None:
            self.watcher.start()
        if self.searcher is not None:
            self.searcher.start()
        self._reporter = threading.Thread(target=self._report_loop, name="daorcs-report", daemon=True)
        self._reporter.start()

    def stop_background(self) -> None:
        self._reporter_stop.set()
        if self.watcher is not None:
            self.watcher.stop()
        if self.searcher is not None:
            self.searcher.stop()
        if self._reporter is not None and self._reporter.is_alive():
            self._reporter.join(timeout=10)

    def _report_loop(self) -> None:
        checked = float("-inf")
        while not self._reporter_stop.is_set():
            # Asking the firewall takes seconds, so not every minute. The rules
            # can also be removed by hand, and the EDR should know.
            if time.monotonic() - checked > ISOLATION_CHECK_SECONDS:
                checked = time.monotonic()
                try:
                    self._isolated = response.is_isolated()
                except (response.ResponseError, OSError, subprocess.SubprocessError) as exc:
                    LOG.debug("Could not read the firewall rules: %s", exc)
            self.send_status()
            self._reporter_stop.wait(STATUS_SECONDS)

    def send_status(self) -> None:
        watching = self.watcher is not None and self.watcher.running
        if self.health is not None:
            self.health.response_state(watching=watching, isolated=self._isolated)
        search = {} if self.searcher is None else {"search": {
            "running": self.searcher.running, "files": self.searcher.files,
            "finished_at": self.searcher.finished_at() or None}}
        self.tell("agent_status", isolated=self._isolated, watching=watching, **search)

    def for_window(self) -> dict[str, Any]:
        """What the user of this PC sees about the agent itself (window.py)."""
        health = self.health.snapshot() if self.health is not None else {}
        kafka, scan = health.get("kafka") or {}, health.get("last_scan") or {}
        return {
            "host": platform.node(), "version": VERSION, "isolated": self._isolated,
            "paused": self.health is not None and self.health.is_paused(),
            "connected": kafka.get("last_publish_ok"), "broker": self._brokers,
            "last_scan": scan.get("finished_at"), "folders": [str(p) for p in self.watch_dirs],
            "sends_other": self.send_files,
            "watching": self.watcher is not None and self.watcher.running,
            "search": None if self.searcher is None else {
                "running": self.searcher.running, "files": self.searcher.files,
                "finished_at": self.searcher.finished_at() or None},
        }

    # -- files that are blocked by hash ------------------------------------

    def _search_roots(self) -> list[Path]:
        roots = [p for p in resolve_watch_patterns(self._search_paths) if p.is_dir()]
        return roots + [p for p in self.watch_dirs if p.is_dir()]

    def _found_blocked(self, path: Path, sha256: str, size: int, mtime_ns: int) -> None:
        """The search found a blocked file. Called from its thread."""
        with self._pending_lock:
            if any(entry[0] == path for entry in self._pending_quarantine):
                return
        LOG.warning("Blocked file found: %s (sha256=%s)", path, sha256)
        record_detection(path, sha256, size, None, event="blocklist_found",
                         assessment={"verdict": verdicts.MALICIOUS})
        self.state.mark_sent(sha256, path, size, mtime_ns)
        self.state.set_reported(sha256, None, False)
        if self.health is not None:
            self.health.verdict_event("blocked")
        self._queue_quarantine(path, sha256, 100)

    def _process_alert(self, alert: dict[str, Any]) -> None:
        process = alert["process"]
        DETECTIONS.info(json.dumps(
            {"detected_at": _utc_now(), "event": "program_alert", "host": platform.node(), **alert},
            separators=(",", ":")))
        LOG.warning("%s: %s (process %s, %s)", alert["description"], process.get("command"),
                    process.get("pid"), alert["action"])
        if self.health is not None:
            self.health.response_count("alerts")
        if alert["action"] == "ended":
            self._notify("STOPPED", process.get("name") or "a program",
                         "the EDR found it malicious; it was running and has been ended")
        self.tell("endpoint_alert", **alert)

    def _malicious_ran(self, path: Path, sha256: str) -> None:
        # Only where a release may put it back again.
        if self._may_restore(path):
            self._queue_quarantine(path, sha256, 100)

    def _may_restore(self, path: Path) -> bool:
        """Inside a folder this agent watches or searches. Nothing else is ever touched."""
        candidate = _normalise_for_compare(path)
        roots = self.watch_dirs + ([] if self.searcher is None else self._search_roots())
        return any(candidate.startswith(_normalise_for_compare(root).rstrip("\\") + "\\")
                   for root in roots)

    def receive_command(self, command: dict[str, Any]) -> None:
        """Carry out one verified command. Called from the listener thread."""
        if command["agent_id"] != self.agent_id or not self.state.first_time(command["id"]):
            return
        action, newest = command["action"], float(self.state.meta("network_order") or 0)
        ok = False
        try:
            if time.time() > command["expires_at"]:
                raise response.ResponseError("it arrived too late, or the clock of this PC is wrong")
            if action == response.KILL:
                detail = response.end_by_id(command["pid"], command["started"])
            elif command["issued_at"] <= newest:
                raise response.ResponseError("a newer order replaced it")
            else:
                if action == response.ISOLATE:
                    detail = response.isolate(self._broker_servers())
                else:
                    detail = response.release()
                self.state.set_meta("network_order", repr(command["issued_at"]))
                self._isolated = action == response.ISOLATE
                self._notify("ISOLATED" if self._isolated else "CONNECTED", platform.node(),
                             "the EDR cut the network of this PC" if self._isolated
                             else "the EDR opened the network again")
            ok = True
        except (response.ResponseError, OSError, subprocess.SubprocessError) as exc:
            detail = str(exc)
        LOG.warning("Command from the EDR: %s -> %s (%s)", action, "done" if ok else "failed", detail)
        if self.health is not None:
            self.health.response_count("commands")
        self.tell("command_result", id=command["id"], action=action, ok=ok, detail=detail[:200])
        self.send_status()

    def _broker_servers(self) -> list[str]:
        """The configured brokers and the addresses they give out themselves."""
        servers = [s for s in self._brokers.split(",") if s.strip()]
        try:
            metadata = self.publisher.producer.list_topics(timeout=10)
        except Exception as exc:  # noqa: BLE001 - KafkaException
            raise response.ResponseError(f"the broker does not answer: {exc}") from exc
        return servers + [f"{b.host}:{b.port}" for b in metadata.brokers.values()]

    def _report_outcomes(self) -> None:
        """Tell the EDR what became of each verdict, until Kafka confirms it was told."""
        for item in self.state.unreported_verdicts():
            sha256 = item["sha256"]
            outcome = self._outcome(sha256, item["verdict"], item["decided_at"])
            if outcome is None:
                continue
            self.tell("verdict_result", sha256=sha256, verdict=item["verdict"],
                      decided_at=item["decided_at"], outcome=outcome[0], detail=outcome[1],
                      on_delivered=lambda s=sha256, at=item["decided_at"]:
                      self.state.set_reported(s, at, True))

    def _outcome(
        self, sha256: str, verdict: str, decided_at: float,
    ) -> tuple[str, str] | None:
        with self._pending_lock:
            if any(entry[1] == sha256 for entry in self._pending_quarantine):
                return None                 # still trying
        stored = any(path.exists() for path, _ in self.state.quarantined(sha256))
        present = False
        for path in self.state.sent_paths(sha256):
            try:
                present = present or (path.is_file() and self._sha256(path) == sha256)
            except OSError:
                continue
        if verdict == verdicts.MALICIOUS:
            if present:
                return "failed", ("quarantine is switched off" if not self.quarantine_enabled
                                  else "the file could not be moved and can still run")
            if not stored and self.searcher is not None \
                    and not self.searcher.knew(decided_at):
                return None                 # the search has not looked everywhere yet
            return ("quarantined", "") if stored else ("not_present", "")
        if stored:
            return "failed", "a copy could not be put back"
        return ("restored", "") if present else ("not_present", "")

    # -- per-file work (runs in worker threads) --------------------------

    def _stable_snapshot(
        self, path: Path, stable_seconds: float,
    ) -> tuple[int, int] | None:
        try:
            if path.is_symlink():
                return None
            before = path.stat()
            if not stat_module.S_ISREG(before.st_mode):
                return None
            if stable_seconds:
                time.sleep(stable_seconds)
            after = path.stat()
        except OSError:
            return None
        if (before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or after.st_size == 0):
            return None
        return after.st_size, after.st_mtime_ns

    @staticmethod
    def _sha256(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as sample:
            for block in iter(lambda: sample.read(1024 * 1024), b""):
                digest.update(block)
        return digest.hexdigest()

    def _classify_pe(self, path: Path, size: int, mtime_ns: int) -> bool:
        """Return True when ``path`` is a PE, using cache → MIME → LIEF."""
        cached = self.state.cached_is_pe(path, size, mtime_ns)
        if cached is not None:
            return cached

        if self.mime_prefilter:
            mime_verdict = mime_is_pe(path)
            if mime_verdict is False:
                self.state.cache_pe_result(path, size, mtime_ns, False)
                return False

        result = is_pe_file(path)
        self.state.cache_pe_result(path, size, mtime_ns, result)
        return result

    def _stable_for(self, path: Path) -> float:
        """Settle time of the most specific watch root containing ``path``."""
        candidate = _normalise_for_compare(path)
        best, best_length = self.stable_seconds, -1
        for root, stable in self._root_stable.items():
            if candidate.startswith(root.rstrip("\\") + "\\") and len(root) > best_length:
                best, best_length = stable, len(root)
        return best

    def _in_downloads(self, path: Path) -> bool:
        candidate = _normalise_for_compare(path)
        return any(candidate.startswith(root.rstrip("\\") + "\\")
                   for root in self._download_roots)

    def _process_other(self, path: Path, size: int, mtime_ns: int) -> bool:
        """A script, shortcut, archive, document or picture in a Downloads folder.

        Scored here. It is sent to the EDR only while ``downloads.send_files`` is
        on and it can do something (see triage.worth_sending): a holiday photo or
        a letter stays on this PC. Returns True if the file was published.
        """
        if not triage.worth_triage(path) or self.state.already_triaged(
                path, size, mtime_ns):
            return False
        assessment = triage.assess(path, is_pe=False)
        if self.send_files and size <= MAX_OTHER_BYTES and triage.worth_sending(path, assessment):
            return self._submit(path, assessment, is_pe=False)
        self._triage_alert(path, size, assessment)
        self.state.mark_triaged(path, size, mtime_ns, assessment.score)
        return False

    def _triage_alert(self, path: Path, size: int, assessment: triage.Assessment) -> None:
        if assessment.score >= self.alert_min_score:
            record_detection(
                path, self._sha256(path), size, None,
                event="download_alert", assessment=assessment.as_record(),
            )
            if self.health is not None:
                self.health.download_alert()
            LOG.warning(
                "Suspicious download %s (score %d: %s)", path, assessment.score,
                "; ".join(item["detail"] for item in assessment.reasons),
            )

    def _blocked_on_sight(self, path: Path, info: os.stat_result) -> bool:
        """Whether a file that is not a program is one the EDR has blocked."""
        if self.searcher is None or not self.state.any_malicious() \
                or info.st_size > self.searcher.max_bytes or time.time() - info.st_mtime < 2:
            return False
        sha256 = self.searcher.hash(path, info)
        if not sha256 or self.state.verdict(sha256) != verdicts.MALICIOUS:
            return False
        self._found_blocked(path, sha256, info.st_size, info.st_mtime_ns)
        return True

    def _must_wait(self, score: int, is_pe: bool) -> bool:
        """Programs always wait for the decision; other files only when they look bad."""
        return is_pe or score >= self.alert_min_score

    def _handle_known(
        self, path: Path, sha256: str, size: int, mtime_ns: int, is_pe: bool = True,
    ) -> None:
        """A new copy of a sample that was already delivered.

        It is not uploaded again, but it must not stay runnable either: the
        second download of a blocked sample used to be ignored entirely.
        """
        assessment = triage.assess(path, is_pe=is_pe, lief=lief)
        record_detection(path, sha256, size, self.publisher.topic,
                         assessment=assessment.as_record(), repeat=True)
        self.state.mark_sent(sha256, path, size, mtime_ns)
        LOG.info("Known sample reappeared: %s (sha256=%s)", path, sha256)
        self._notify("ANALYZING", path.name,
                     "already sent to the EDR, waiting for its decision")
        if self._must_wait(assessment.score, is_pe):
            self._queue_quarantine(path, sha256, assessment.score)

    def _handle_verdict(
        self, path: Path, sha256: str, size: int, mtime_ns: int, verdict: str,
        is_pe: bool = True,
    ) -> None:
        """A file the EDR has already decided on: no upload needed."""
        if verdict == verdicts.MALICIOUS:
            assessment = triage.assess(path, is_pe=is_pe, lief=lief)
            record_detection(path, sha256, size, None, assessment={
                **assessment.as_record(), "verdict": verdict})
            self._queue_quarantine(path, sha256, assessment.score)
        else:
            LOG.info("Leaving %s alone: the EDR cleared it (sha256=%s)", path, sha256)
        self.state.mark_sent(sha256, path, size, mtime_ns)

    def receive_verdict(self, item: dict[str, Any]) -> bool:
        """Store a verified verdict. Called from the listener thread."""
        stored = self.state.store_verdict(item)
        if stored and self.health is not None:
            self.health.verdict_event("received")
        if stored and self.watcher is not None:
            self.watcher.verdicts_changed()
        if stored and self.searcher is not None and item["verdict"] == verdicts.MALICIOUS:
            self.searcher.verdicts_changed()
        return stored

    def _apply_verdicts(self) -> None:
        for item in self.state.pending_verdicts():
            try:
                if item["verdict"] == verdicts.BENIGN:
                    done = self._release(item)
                else:
                    done = self._block(item)
            except (OSError, sqlite3.Error):
                LOG.exception("Could not apply the verdict for %s", item["sha256"])
                continue
            if done:
                self.state.verdict_applied(item)

    def _block(self, item: dict[str, Any]) -> bool:
        """Quarantine copies left in place earlier. Others are caught on sight."""
        sha256 = item["sha256"]
        for path in self.state.sent_paths(sha256):
            try:
                if not path.is_file() or self._sha256(path) != sha256:
                    continue
                size = path.stat().st_size
            except OSError:
                continue
            record_detection(path, sha256, size, None, event="verdict_blocked",
                             assessment=self._verdict_details(item))
            if not self.quarantine_enabled:
                LOG.warning("%s is malicious according to the EDR, but quarantine is "
                            "switched off; it can still run", path)
                continue
            self._queue_quarantine(path, sha256, 100)
            if self.health is not None:
                self.health.verdict_event("blocked")
        return True

    def _release(self, item: dict[str, Any]) -> bool:
        """Put every quarantined copy back. False means try again next scan."""
        sha256, complete = item["sha256"], True
        known = self.state.quarantined(sha256)
        if not known and any(self.quarantine_dir.glob(f"{sha256}_*")):
            LOG.warning("%s was cleared, but it was quarantined by an older agent that did "
                        "not record where it came from; restore it by hand from %s",
                        sha256, self.quarantine_dir)
        if not known:
            self._notify_cleared(sha256)
        for stored, original in known:
            if not stored.exists():
                self.state.forget_quarantine(stored)
                continue
            if not self._may_restore(original):
                LOG.warning("Not restoring %s: its folder is not watched any more", original)
                complete = False
                continue
            try:
                restored = verdicts.restore_file(stored, original, self._sha256, sha256)
            except (OSError, ValueError) as exc:
                LOG.warning("Could not restore %s: %s", original, exc)
                complete = False
                continue
            stat = restored.stat()
            # Before forgetting the quarantine, so a crash cannot re-block it.
            self.state.mark_sent(sha256, restored, stat.st_size, stat.st_mtime_ns)
            self.state.forget_quarantine(stored)
            record_detection(restored, sha256, stat.st_size, None,
                             event="verdict_released",
                             assessment=self._verdict_details(item))
            LOG.info("Released %s -> %s", stored, restored)
            if self.health is not None:
                self.health.verdict_event("released")
            self._notify("RELEASED", restored.name,
                         "the EDR found it safe; it is back in its folder")
        if complete:
            self._release_failures.pop(sha256, None)
            return True
        failures = self._release_failures.get(sha256, 0) + 1
        self._release_failures[sha256] = failures
        if failures < RELEASE_ATTEMPTS:
            return False
        LOG.error("Giving up on restoring %s; a copy is still in %s",
                  sha256, self.quarantine_dir)
        self._release_failures.pop(sha256, None)
        return True

    @staticmethod
    def _verdict_details(item: dict[str, Any]) -> dict[str, Any]:
        return {"verdict": item["verdict"], "verdict_reason": item["reason"],
                "run_id": item["run_id"]}

    def _queue_quarantine(self, path: Path, sha256: str, score: int) -> None:
        verdict = self.state.verdict(sha256)
        if verdict == verdicts.BENIGN:
            return
        if self.quarantine_enabled and (
                verdict == verdicts.MALICIOUS or score >= self.quarantine_min_score):
            with self._pending_lock:
                self._pending_quarantine.append((path, sha256, 0))

    def _process_file(self, path: Path) -> bool:
        """Return True if the file was published. Runs in a worker thread."""
        try:
            stat = path.stat()
        except OSError:
            return False
        if stat.st_size == 0:
            return False

        # Fast path: unchanged since last delivery → no sleep, no hash, no PE.
        if self.state.already_sent(path, stat.st_size, stat.st_mtime_ns):
            return False

        in_downloads = self._in_downloads(path)
        if (in_downloads and triage.is_partial(path)
                and time.time() - stat.st_mtime < self.partial_grace):
            return False

        if not self._classify_pe(path, stat.st_size, stat.st_mtime_ns):
            if self._blocked_on_sight(path, stat) or not in_downloads:
                return False
            return self._process_other(path, stat.st_size, stat.st_mtime_ns)
        return self._submit(path, None, is_pe=True)

    def _submit(self, path: Path, assessment: triage.Assessment | None, is_pe: bool) -> bool:
        """Send one file that the EDR does not know yet. True if it was published."""
        stable_seconds = self._stable_for(path)
        snapshot = self._stable_snapshot(path, stable_seconds)
        if snapshot is None:
            return False
        size, mtime_ns = snapshot

        sha256 = self._sha256(path)
        try:
            current = path.stat()
        except OSError:
            return False
        if current.st_size != size or current.st_mtime_ns != mtime_ns:
            LOG.info("File changed during inspection; will retry: %s", path)
            return False
        verdict = self.state.verdict(sha256)
        if verdict is not None:
            self._handle_verdict(path, sha256, size, mtime_ns, verdict, is_pe)
            return False
        if self.state.contains(sha256):
            self._handle_known(path, sha256, size, mtime_ns, is_pe)
            return False
        with self._pending_lock:
            if sha256 in self._claimed:
                return False  # identical copy in this scan; next scan sees it as known
            self._claimed.add(sha256)

        assessment = assessment or triage.assess(path, is_pe=True, lief=lief)
        details = assessment.as_record()
        self.publisher.publish(path, sha256, size, details)
        # Logged before delivery is confirmed, so a detection is visible even
        # while the broker is down - but once, not on every retry.
        with self._pending_lock:
            first_time = sha256 not in self._recorded
            self._recorded.add(sha256)
            self._pending_delivery.append(_Published(
                path, sha256, size, mtime_ns, assessment.score, is_pe))
        if first_time:
            record_detection(path, sha256, size, self.publisher.topic,
                             assessment=details)
        return True

    def _confirm_deliveries(
        self, delivered: bool, errors: dict[str, str],
    ) -> None:
        """Remember and block the samples Kafka acknowledged.

        A sample is marked sent only here. It used to be marked as soon as it
        was buffered, so a broker outage lost it for good: never delivered,
        never retried and never quarantined.
        """
        with self._pending_lock:
            pending, self._pending_delivery = self._pending_delivery, []
            self._claimed.clear()
        for item in pending:
            if not delivered or item.sha256 in errors:
                LOG.warning("Delivery of %s unconfirmed (%s); left in place, will retry",
                            item.path, errors.get(item.sha256, "timeout"))
                continue
            self.state.mark_sent(item.sha256, item.path, item.size, item.mtime_ns)
            if self.health is not None:
                self.health.sample_published(item.path.name, item.sha256, item.size)
            LOG.info("Published sample %s (%s bytes, score %d, sha256=%s)",
                     item.path.name, item.size, item.score, item.sha256)
            self._notify("ANALYZING", item.path.name, "sent to the EDR for analysis")
            if self._must_wait(item.score, item.is_pe):
                self._queue_quarantine(item.path, item.sha256, item.score)

    def _quarantine_pending(self) -> None:
        with self._pending_lock:
            pending, self._pending_quarantine = self._pending_quarantine, []
        blocked = 0
        for path, sha256, attempts in pending:
            if self.state.verdict(sha256) == verdicts.BENIGN:
                continue  # cleared while this was waiting
            try:
                # While waiting for a retry the path may have been reused.
                if not path.exists() or self._sha256(path) != sha256:
                    continue
            except OSError:
                pass  # locked for reading: the move below decides
            malicious = self.state.verdict(sha256) == verdicts.MALICIOUS
            if malicious and self.end_malicious:
                ended = response.end_by_path(path)      # a running file cannot be moved
                if ended:
                    LOG.warning("Ended %d process(es) of %s", ended, path)
            moved = quarantine_file(path, sha256, self.quarantine_dir)
            if moved is None:
                if attempts + 1 < QUARANTINE_ATTEMPTS:
                    with self._pending_lock:
                        self._pending_quarantine.append((path, sha256, attempts + 1))
                else:
                    LOG.error("Giving up on quarantining %s; it can still run", path)
                    self.state.set_reported(sha256, None, False)
                continue
            blocked += 1
            self.state.record_quarantine(moved, sha256, path)
            self.state.set_reported(sha256, None, False)    # the EDR may have heard "not here"
            LOG.info("Quarantined %s -> %s", path, moved)
            self._notify("BLOCKED", path.name,
                         "the EDR found it malicious; moved to quarantine"
                         if self.state.verdict(sha256) == verdicts.MALICIOUS
                         else "moved to quarantine until the EDR has decided")
        if blocked:
            LOG.info("Blocked %d sample(s) from execution this scan", blocked)

    def _notify(self, status: str, name: str, detail: str) -> None:
        if self.notify_enabled:
            self._notifier.add(f"{status}: {_printable(name)}\n{detail}")

    def _notify_cleared(self, sha256: str) -> None:
        """Say so when a file that was never moved turns out to be safe."""
        for path in self.state.sent_paths(sha256):
            try:
                unchanged = path.is_file() and self._sha256(path) == sha256
            except OSError:
                continue
            if unchanged:
                self._notify("SAFE", path.name, "the EDR found nothing malicious")

    # -- streaming directory walker -------------------------------------

    def _walk_root(self, root: Path) -> Iterator[Path]:
        if not root.is_dir():
            LOG.warning("Watch directory is unavailable: %s", root)
            return
        for current, dirs, names in os.walk(root, followlinks=False):
            current_path = Path(current)
            if _is_excluded(current_path, self.excludes):
                dirs[:] = []
                continue
            dirs[:] = [
                name for name in dirs
                if not (current_path / name).is_symlink()
                and not _is_excluded(current_path / name, self.excludes)
            ]
            for name in names:
                yield current_path / name

    def _resolve_roots(self) -> list[Path]:
        """Resolve watch entries and Downloads folders to concrete roots.

        Runs every scan, so an account created later is picked up without a
        restart.
        """
        roots: dict[str, Path] = {}
        stable_for: dict[str, float] = {}
        for pattern, stable in self._watch_entries:
            for path in resolve_watch_patterns([pattern]):
                key = _normalise_for_compare(path)
                roots[key] = path
                stable_for[key] = stable
        downloads = {key for key in roots if key.rsplit("\\", 1)[-1] == "downloads"}
        if self.downloads_enabled:
            for path in triage.downloads_dirs():
                key = _normalise_for_compare(path)
                roots.setdefault(key, path)
                stable_for.setdefault(key, self.stable_seconds)
                downloads.add(key)
        self._root_stable = stable_for
        self._download_roots = tuple(sorted(downloads))
        resolved = [roots[key] for key in sorted(roots)]
        if self.health is not None:
            self.health.set_watch_dirs(
                resolved, [roots[key] for key in self._download_roots])
        return resolved

    def _refresh_watch_dirs(self) -> list[Path]:
        resolved = self._resolve_roots()
        if resolved != self.watch_dirs:
            LOG.info(
                "Watch set changed: %s -> %s",
                ", ".join(str(p) for p in self.watch_dirs) or "<empty>",
                ", ".join(str(p) for p in resolved) or "<empty>",
            )
            self.watch_dirs = resolved
        return resolved

    def _files(self) -> Iterator[Path]:
        """Stream candidates from every watch root in parallel.

        Each root has its own producer thread feeding a shared bounded queue.
        Consumers block when the queue is full, which gives backpressure to
        the walkers instead of buffering the whole tree.
        """
        import queue

        watch_dirs = self._refresh_watch_dirs()
        if not watch_dirs:
            LOG.warning(
                "No watch directories resolved from %s; nothing to scan",
                ", ".join(self._watch_patterns),
            )
            return

        max_queued = max(1024, self.scan_workers * 64)
        q: "queue.Queue[Path | None]" = queue.Queue(maxsize=max_queued)
        stop = threading.Event()

        def produce(root: Path) -> None:
            try:
                for path in self._walk_root(root):
                    if stop.is_set():
                        return
                    while not stop.is_set():
                        try:
                            q.put(path, timeout=0.5)
                            break
                        except queue.Full:
                            continue
            except Exception:  # noqa: BLE001
                LOG.exception("Walker for %s failed", root)
            finally:
                q.put(None)

        workers = min(self.dir_workers, max(1, len(watch_dirs)))
        producers = [
            threading.Thread(
                target=produce, args=(root,),
                name=f"daorcs-walk-{root.name}", daemon=True,
            )
            for root in watch_dirs
        ]
        # Cap concurrent producers; the queue bounds memory regardless.
        active = 0
        pending = list(producers)
        try:
            while pending or active > 0:
                while pending and active < workers:
                    thread = pending.pop(0)
                    thread.start()
                    active += 1
                item = q.get()
                if item is None:
                    active -= 1
                    continue
                yield item
        finally:
            stop.set()
            for thread in producers:
                thread.join(timeout=1)

    # -- scan loop ------------------------------------------------------

    def scan_once(self) -> None:
        started = time.monotonic()
        if self.health is not None:
            self.health.scan_started()
        # Same thread as the quarantine, so a file is never moved twice at once.
        self._apply_verdicts()

        file_count = 0
        published = 0
        with ThreadPoolExecutor(
            max_workers=self.scan_workers, thread_name_prefix="daorcs-scan",
        ) as pool:
            # Submit incrementally so the pool can start work while the walker
            # is still discovering files, and so a 300k-file tree does not
            # create 300k Future objects up front.
            in_flight: set = set()
            max_in_flight = self.scan_workers * 8
            for path in self._files():
                file_count += 1
                while len(in_flight) >= max_in_flight:
                    done, in_flight = _wait_some(in_flight, published)
                    published = done
                in_flight.add(pool.submit(self._process_file, path))
            for fut in as_completed(in_flight):
                try:
                    if fut.result():
                        published += 1
                except (OSError, RuntimeError, TimeoutError) as exc:
                    LOG.error("Could not publish: %s", exc)
                    if self.health is not None:
                        if isinstance(exc, (RuntimeError, TimeoutError)):
                            self.health.publish_failed(str(exc))
                        else:
                            self.health.record_error(str(exc))

        delivered = True
        errors: dict[str, str] = {}
        try:
            with self._flush_lock:
                errors = self.publisher.flush(self.flush_timeout)
            if errors:
                message = "Kafka delivery failed: " + "; ".join(
                    sorted(set(errors.values())))
                LOG.error("%s", message)
                if self.health is not None:
                    self.health.publish_failed(message)
        except TimeoutError as exc:
            delivered = False
            LOG.error("Kafka flush failed: %s", exc)
            if self.health is not None:
                self.health.publish_failed(str(exc))

        # Only now that the bytes are confirmed do the samples leave the user's
        # reach. Doing it earlier would quarantine a file Kafka never received.
        self._confirm_deliveries(delivered, errors)
        self._quarantine_pending()
        self._report_outcomes()

        if self.health is not None:
            self.health.scan_finished(time.monotonic() - started, file_count)
        LOG.debug(
            "Scan finished: %d candidate files, %d published",
            file_count, published,
        )

    def run(
        self,
        once: bool = False,
        stop_event: threading.Event | None = None,
    ) -> None:
        LOG.info(
            "Monitoring %s (patterns: %s); Kafka topic %s; scan_workers=%d "
            "dir_workers=%d mime_prefilter=%s",
            ", ".join(str(p) for p in self.watch_dirs) or "<none resolved>",
            ", ".join(self._watch_patterns),
            self.publisher.topic, self.scan_workers, self.dir_workers,
            self.mime_prefilter,
        )
        if self.health is not None:
            self.health.set_state("running")
        while True:
            if stop_event is not None and stop_event.is_set():
                return
            # Park here while scans are paused (POST /api/v1/control); the
            # API keeps serving health and detections the whole time.
            if self.health is not None:
                self.health.pause_barrier(stop_event)
            self.scan_once()
            if once:
                return
            if stop_event is None:
                time.sleep(self.scan_interval)
            elif stop_event.wait(self.scan_interval):
                return


@dataclass(frozen=True)
class _Published:
    """A sample handed to Kafka whose delivery is not confirmed yet."""

    path: Path
    sha256: str
    size: int
    mtime_ns: int
    score: int
    is_pe: bool = True


def _wait_some(in_flight: set, published: int) -> tuple[int, set]:
    """Block until at least one future completes; drain any that are done.

    Returns (running_published_count, remaining_futures). This keeps the
    in-flight set bounded without ever blocking on the whole batch.
    """
    from concurrent.futures import wait, FIRST_COMPLETED
    done, not_done = wait(in_flight, return_when=FIRST_COMPLETED)
    for fut in done:
        try:
            if fut.result():
                published += 1
        except (OSError, RuntimeError, TimeoutError) as exc:
            LOG.error("Could not publish: %s", exc)
    return published, set(not_done)


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


def _configure_bootstrap_logging(path: Path | None = None) -> Path:
    if path is None:
        path = default_log_dir() / "service.log"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        path = (
            Path(os.environ.get("TEMP", r"C:\Windows\Temp")) / "daorcs-agent.log"
        )
        path.parent.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )],
        force=True,
    )
    return path


def detections_path(config: dict[str, Any]) -> Path:
    configured = config.get("detections_file")
    if isinstance(configured, str) and configured.strip():
        return expand_path(configured)
    log_path = config.get("log_file")
    if isinstance(log_path, str) and log_path.strip():
        return expand_path(log_path).parent / "detections.log"
    return default_log_dir() / "detections.log"


def _configure_detections_logging(config: dict[str, Any]) -> None:
    for handler in list(DETECTIONS.handlers):
        DETECTIONS.removeHandler(handler)
        handler.close()
    try:
        path = detections_path(config)
        path.parent.mkdir(parents=True, exist_ok=True)
        handler: logging.Handler = RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
    except OSError:
        LOG.warning(
            "Could not open the detections log; detections will only appear "
            "in the agent log", exc_info=True,
        )
        return
    handler.setFormatter(logging.Formatter("%(message)s"))
    DETECTIONS.addHandler(handler)
    DETECTIONS.setLevel(logging.INFO)
    DETECTIONS.propagate = False


def record_detection(
    path: Path, sha256: str, size: int, topic: str | None,
    event: str = "sample_detected",
    assessment: dict[str, Any] | None = None,
    repeat: bool = False,
) -> None:
    record: dict[str, Any] = {
        "detected_at": _utc_now(),
        "event": event,
        "file_name": path.name,
        "file_path": str(path),
        "file_size": size,
        "sha256": sha256,
        "host": platform.node(),
        "username": _current_username(),
        "kafka_topic": topic,
        "agent_version": VERSION,
    }
    if repeat:
        record["repeat"] = True
    record.update(assessment or {})
    DETECTIONS.info(json.dumps(record, separators=(",", ":")))


def _restrict_acl(target: Path) -> bool:
    """Replace the DACL with exactly SYSTEM and Administrators.

    Stripping inheritance is not enough. A file that was *copied* into place
    carries explicit ACEs, and %TEMP% stamps Owner Rights (S-1-3-0) on them -
    an ACE /inheritance:r leaves alone, because it is not inherited. Owner
    Rights grants the owner full control, so the downloading user kept read
    access to a sample that looked quarantined. Verified: a Python-created
    file was denied, a copy2'd one stayed readable.

    So the DACL is rebuilt from scratch and marked protected, leaving exactly
    two entries. There is deliberately no icacls fallback: it cannot drop
    unknown explicit ACEs, and "/remove:r" is not even accepted by this
    Windows (exit 87), so it would report success while leaving the sample
    readable. pywin32 is a declared agent dependency.

    Returns True when the DACL was replaced.
    """
    path = str(target)
    try:
        import win32con
        import win32security

        dacl = win32security.ACL()
        for sid_text in ("S-1-5-18", "S-1-5-32-544"):
            sid = win32security.ConvertStringSidToSid(sid_text)
            dacl.AddAccessAllowedAce(
                win32security.ACL_REVISION, win32con.GENERIC_ALL, sid
            )
        sd = win32security.SECURITY_DESCRIPTOR()
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        win32security.SetFileSecurity(
            path,
            win32security.DACL_SECURITY_INFORMATION
            | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            sd,
        )
        return True
    except Exception as exc:  # noqa: BLE001 - a quarantine must never raise
        LOG.error(
            "Could not restrict ACL on %s (%s). The file is renamed but still "
            "readable, so it is blocked from execution only, not from access.",
            target, exc,
        )
        return False


def quarantine_file(path: Path, sha256: str, dest_dir: Path) -> Path | None:
    """Move a detected sample somewhere it can no longer be executed.

    Two independent barriers, because either alone is bypassable:

      * the file is renamed with a non-image extension, so the loader will not
        map it even if the ACLs are later relaxed or the file is copied out;
      * inheritance is stripped so only SYSTEM and Administrators retain
        access, which denies the downloading user read and execute.

    Returns the new path, or None when the move failed. A failure never
    deletes anything: the file is left exactly where it was, because it is
    still runnable and destroying it without a confirmed copy would be worse
    than leaving it alone.
    """
    if not path.exists():
        return None
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        LOG.warning("Could not create quarantine directory %s: %s", dest_dir, exc)
        return None

    # A name near the 255-character limit plus the hash would not fit, the move
    # would fail, and the sample would stay runnable.
    name = path.name[-100:]
    target = dest_dir / f"{sha256}_{name}.quarantined"
    duplicate = 1
    while target.exists():
        target = dest_dir / f"{sha256}_{duplicate}_{name}.quarantined"
        duplicate += 1

    try:
        shutil.move(str(path), str(target))
    except OSError as exc:
        LOG.warning("Could not quarantine %s: %s", path, exc)
        return None
    _restrict_acl(target)
    return target


def _printable(name: str) -> str:
    """A file name is attacker-controlled: no line breaks or reversed text."""
    clean = "".join(char if char.isprintable() else "?" for char in name)
    return clean if len(clean) <= 80 else clean[:60] + "..." + clean[-17:]


def _send_box(session: int, title: str, message: str, style: int, seconds: int) -> None:
    """WTSSendMessage through ctypes, because pywin32's version holds the interpreter
    lock until the box closes: no scan, no verdict and no heartbeat meanwhile."""
    import ctypes
    from ctypes import wintypes

    send = ctypes.WinDLL("wtsapi32", use_last_error=True).WTSSendMessageW
    send.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.DWORD,
                     wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                     ctypes.POINTER(wintypes.DWORD), wintypes.BOOL]
    send.restype = wintypes.BOOL
    answer = wintypes.DWORD()
    size = [len(text.encode("utf-16-le")) for text in (title, message)]     # in bytes
    if not send(None, session, title, size[0], message, size[1], style, seconds,
                ctypes.byref(answer), True):
        raise ctypes.WinError(ctypes.get_last_error())


def notify_user(title: str, message: str, seconds: int = NOTIFY_SECONDS) -> bool:
    """Show a message on the desktop of everyone logged in. Never raises.

    The service runs in session 0, which has no desktop, so an ordinary toast
    would never be seen. Windows delivers these messages to the user's session.
    Blocks until the box is closed or times out.
    """
    try:
        import win32con
        import win32ts

        shown = False
        for session in win32ts.WTSEnumerateSessions():
            if session["SessionId"] == 0 or session["State"] != win32ts.WTSActive:
                continue
            _send_box(
                session["SessionId"], title, message,
                win32con.MB_OK | win32con.MB_ICONINFORMATION | win32con.MB_SETFOREGROUND, seconds)
            shown = True
        return shown
    except Exception as exc:  # noqa: BLE001 - a popup must never fail a scan
        LOG.warning("Could not show a desktop message: %s", exc)
        return False


class Notifier:
    """Shows messages one box at a time, without ever delaying a scan.

    Whatever happens while a box is open is combined into the next one, so a
    folder full of new files does not bury the user in boxes.
    """

    MAX_LINES = 5

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._waiting: list[str] = []
        self._running = False

    def add(self, message: str) -> None:
        with self._lock:
            self._waiting.append(message)
            if self._running:
                return
            self._running = True
        threading.Thread(target=self._show, name="notify", daemon=True).start()

    def _show(self) -> None:
        while True:
            time.sleep(NOTIFY_GATHER_SECONDS)
            with self._lock:
                messages, self._waiting = self._waiting, []
                if not messages:
                    self._running = False
                    return
            # Newest first: the latest status is the one that still holds.
            messages.reverse()
            text = "\n\n".join(messages[:self.MAX_LINES])
            if len(messages) > self.MAX_LINES:
                text += f"\n\n... and {len(messages) - self.MAX_LINES} more"
            notify_user("DaOrcs Endpoint Agent", text)


def _configure_logging(config: dict[str, Any]) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    log_path = config.get("log_file")
    if isinstance(log_path, str) and log_path:
        path = expand_path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(RotatingFileHandler(
            path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
        ))
    logging.basicConfig(
        level=getattr(logging, str(config.get("log_level", "INFO")).upper(), None)
        or logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
        force=True,
    )
    _configure_detections_logging(config)


# ---------------------------------------------------------------------------
# Tail helper for the detections endpoint
# ---------------------------------------------------------------------------


def _tail_jsonl(path: Path, limit: int) -> list[dict[str, Any]]:
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            position = handle.tell()
            data = b""
            block = 64 * 1024
            while position > 0 and data.count(b"\n") <= limit:
                step = min(block, position)
                position -= step
                handle.seek(position)
                data = handle.read(step) + data
    except OSError:
        return []

    records: list[dict[str, Any]] = []
    for line in data.splitlines()[-limit:]:
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records


# ---------------------------------------------------------------------------
# Flask API
# ---------------------------------------------------------------------------


def build_flask_app(
    health: AgentHealth, detections_file: Path, max_limit: int = 500,
) -> Flask:
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    @app.get("/health")
    @app.get("/api/v1/ping")
    def ping():
        return jsonify({
            "status": "ok",
            "service": "DaOrcsEndpointAgent",
            "version": VERSION,
            "host": platform.node(),
            "time": _utc_now(),
        })

    @app.get("/api/v1/health")
    @app.get("/api/v1/heartbeat")
    @app.get("/api/v1/agent")
    def heartbeat():
        return jsonify(health.snapshot())

    @app.get("/api/v1/detections")
    def detections():
        try:
            limit = int(request.args.get("limit", "20"))
        except ValueError:
            limit = 20
        limit = max(1, min(limit, max_limit))
        records = _tail_jsonl(detections_file, limit)
        return jsonify({
            "file": str(detections_file),
            "count": len(records),
            "detections": records,
        })

    @app.post("/api/v1/control")
    def control():
        """Scan pause / resume switch for the panel's Terminate/Start buttons.

        The agent ships as a Windows service, so a remote "start the service"
        is impossible (nothing listens once it is stopped). The symmetric,
        remote-controllable control is the scan loop: ``stop`` parks it after
        the current scan, ``start`` releases it. Heartbeat and detections keep
        answering in both states.
        """
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action") or "").strip().lower()
        if action == "stop":
            health.pause_scans()
        elif action == "start":
            health.resume_scans()
        else:
            return jsonify({
                "error": "unknown action",
                "detail": "expected {\"action\": \"stop\"} or {\"action\": \"start\"}",
            }), 400
        return jsonify({
            "ok": True,
            "action": action,
            "scan_paused": health.is_paused(),
        })

    @app.errorhandler(404)
    def not_found(_err):
        return jsonify({
            "error": "not found",
            "endpoints": [
                "GET /health",
                "GET /api/v1/health",
                "GET /api/v1/detections?limit=20",
                "POST /api/v1/control {\"action\": \"stop\"|\"start\"}",
            ],
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(_err):
        return jsonify({
            "error": "method not allowed",
            "detail": "read-only GET, plus POST /api/v1/control",
        }), 405

    return app


class AgentApiServer:
    """Heartbeat HTTP server (Flask) inside the agent process.

    GET routes are read-only; POST /api/v1/control is the one deliberate
    write (scan pause / resume for the panel's Terminate/Start buttons).
    """

    def __init__(self, health: AgentHealth, config: dict[str, Any]):
        api = config.get("api") or {}
        self.health = health
        self.host = str(api.get("host") or DEFAULT_API_HOST)
        self.port = int(api.get("port") or DEFAULT_API_PORT)
        self.detections_file = detections_path(config)
        self._app = build_flask_app(self.health, self.detections_file)
        self._server = None
        self._thread: threading.Thread | None = None

    @staticmethod
    def _is_loopback(host: str) -> bool:
        import ipaddress
        if host.strip().lower() in ("localhost", "::1"):
            return True
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return False

    def start(self) -> bool:
        if not self._is_loopback(self.host):
            LOG.warning(
                "Agent API is unauthenticated and listening beyond loopback (%s). "
                "Restrict port %s to the panel's subnet with a firewall rule.",
                self.host, self.port,
            )
        try:
            from werkzeug.serving import make_server
            self._server = make_server(
                self.host, self.port, self._app, threaded=True,
            )
        except OSError as exc:
            LOG.error(
                "Agent API could not bind %s:%s: %s", self.host, self.port, exc,
            )
            return False
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="daorcs-agent-api", daemon=True,
        )
        self._thread.start()
        LOG.info(
            "Agent API (Flask) listening on http://%s:%s (no auth)",
            self.host, self.port,
        )
        return True

    def stop(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        try:
            server.shutdown()
            server.server_close()
        except OSError:
            LOG.debug("Agent API shutdown raised", exc_info=True)
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


# ---------------------------------------------------------------------------
# Runner / self-test / service
# ---------------------------------------------------------------------------


def _run_agent(
    config_path: Path,
    stop_event: threading.Event | None = None,
    once: bool = False,
    service: bool = False,
) -> int:
    LOG.info(
        "DaOrcs endpoint agent %s starting (config %s)", VERSION, config_path,
    )
    if not LIEF_AVAILABLE:
        raise RuntimeError(
            "LIEF is required for PE analysis and is not importable. "
            "Reinstall the agent or fix the PyInstaller bundle."
        )
    config = load_config(config_path)
    _configure_logging(config)
    LOG.info("Configuration loaded from %s", config_path)

    from confluent_kafka import Producer

    kafka_settings = dict(config["kafka"].get("producer_config", {}))
    kafka_settings["bootstrap.servers"] = config["kafka"]["bootstrap_servers"]
    kafka_settings.setdefault(
        "client.id", f"daorcs-endpoint-agent-{platform.node()}",
    )
    kafka_settings.setdefault("enable.idempotence", True)
    producer = Producer(kafka_settings)

    state_path = expand_path(config.get("state_file", str(DEFAULT_STATE)))
    health = AgentHealth(config, config_path, service_mode=service)
    agent = EndpointAgent(config, producer, state_path, health=health)

    api = AgentApiServer(health, config)
    if (config.get("api") or {}).get("enabled", True):
        api.start()
    shown, port = window.settings(config)
    desk = window.WindowServer(window.build_app(
        agent.for_window, state_path, detections_path(config), port), port) if shown and not once else None
    if desk is not None:
        desk.start()
    listener = _verdict_listener(config, agent, health)
    commands = _command_listener(config, agent, health)
    if not once:
        agent.start_background()
    try:
        agent.run(once=once, stop_event=stop_event)
    finally:
        health.set_state("stopping")
        for part in (listener, commands):
            if part is not None:
                part.stop()
        agent.stop_background()
        api.stop()
        if desk is not None:
            desk.stop()
        try:
            producer.flush(60)
        except Exception:  # noqa: BLE001
            LOG.debug("Final producer flush raised", exc_info=True)
        agent.close()
    return 0


def _verdict_listener(
    config: dict[str, Any], agent: EndpointAgent, health: AgentHealth,
) -> verdicts.VerdictListener | None:
    settings = config.get("verdicts") or {}
    if not settings.get("enabled", True) or not settings.get("public_key", "").strip():
        LOG.info("EDR verdicts are off (verdicts.public_key is not set)")
        return None
    try:
        key = verdicts.load_public_key(settings["public_key"])
    except (ImportError, verdicts.VerdictError) as exc:
        # Detection must keep working even when this part cannot.
        LOG.error("EDR verdicts are off: %s", exc)
        health.record_error(f"verdicts are off: {exc}")
        return None
    from confluent_kafka import Consumer
    listener = verdicts.VerdictListener(
        Consumer,
        {**(config["kafka"].get("consumer_config") or {}),
         "bootstrap.servers": config["kafka"]["bootstrap_servers"]},
        settings.get("topic") or verdicts.DEFAULT_TOPIC, key, agent.receive_verdict,
        on_rejected=lambda _reason: health.verdict_event("rejected"),
    )
    listener.start()
    health.verdict_event("listening")
    return listener


def _command_listener(
    config: dict[str, Any], agent: EndpointAgent, health: AgentHealth,
) -> response.CommandListener | None:
    settings, reply = config.get("verdicts") or {}, config.get("response") or {}
    if (not reply.get("commands", True) or not settings.get("enabled", True)
            or not settings.get("public_key", "").strip()):
        LOG.info("Commands from the EDR are off")
        return None
    try:
        key = verdicts.load_public_key(settings["public_key"])
    except (ImportError, verdicts.VerdictError):
        return None                             # already logged for the verdicts
    from confluent_kafka import Consumer
    listener = response.CommandListener(
        Consumer,
        {**(config["kafka"].get("consumer_config") or {}),
         "bootstrap.servers": config["kafka"]["bootstrap_servers"]},
        reply.get("topic") or response.DEFAULT_TOPIC, key, agent.receive_command,
        on_rejected=lambda _reason: health.verdict_event("rejected"),
    )
    listener.start()
    return listener


def _release_isolation() -> int:
    try:
        print(f"OK   {response.release()}")
        return 0
    except (response.ResponseError, OSError, subprocess.SubprocessError) as exc:
        print(f"FAIL {exc}; run this as administrator")
        return 1


def _set_verdict_key(config_path: Path, key: str) -> int:
    """Write the EDR's public key into agent.json, leaving the rest as it is."""
    try:
        verdicts.load_public_key(key)
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
        section = config.setdefault("verdicts", {})
        section["public_key"] = key.strip()
        section["enabled"] = True
        temporary = config_path.with_suffix(".json.new")
        temporary.write_text(json.dumps(config, indent=2), encoding="utf-8")
        load_config(temporary)
        os.replace(temporary, config_path)
    except (OSError, ValueError, AttributeError) as exc:
        print(f"FAIL {exc}")
        return 1
    print(f"OK   verdict key saved in {config_path}; restart DaOrcsEndpointAgent to use it")
    return 0


def _self_test(config_path: Path, produce_test: bool = False) -> int:
    print(f"DaOrcs endpoint agent {VERSION}")
    print(f"Python {platform.python_version()} on {platform.platform()}")
    print(f"Config: {config_path}")
    try:
        config = load_config(config_path)
    except (ValueError, OSError) as exc:
        print(f"FAIL config: {exc}")
        return 1

    print("OK   config is valid JSON and required keys are present")
    try:
        _configure_logging(config)
    except OSError as exc:
        print(f"WARN could not open log file: {exc}")

    print("     watch patterns and resolved directories:")
    for pattern, stable in _watch_entries_with_stable(config):
        expanded = expand_path(pattern)
        if (glob_module.has_magic(str(expanded))
                or expand_watch_pattern(pattern) != [expanded]):
            matches = resolve_watch_patterns([pattern])
            if matches:
                print(f"OK   {pattern}  (stable_seconds={stable})")
                for p in matches:
                    print(f"       -> {p}")
            else:
                print(f"WARN {pattern}  matched nothing yet (stable_seconds={stable})")
        else:
            if expanded.is_dir():
                print(f"OK   {expanded}  (stable_seconds={stable})")
            else:
                print(f"WARN {expanded} does not exist yet (stable_seconds={stable})")

    if (config.get("downloads") or {}).get("enabled", False):
        found = triage.downloads_dirs()
        print(f"{'OK  ' if found else 'WARN'} Downloads folders of all users: {len(found)}")
        for p in found:
            print(f"       -> {p}")
    else:
        print("WARN downloads.enabled is off; only watch_dirs are monitored")

    excludes = _expand_excludes(config.get("watch_excludes", []))
    print(f"OK   {len(excludes)} exclude path(s) active")
    for ex in excludes:
        print(f"       ! {ex}")

    print(
        f"OK   scan_workers={config.get('scan_workers', DEFAULT_SCAN_WORKERS)}, "
        f"dir_workers={config.get('dir_workers', DEFAULT_DIR_WORKERS)}, "
        f"flush_timeout={config.get('flush_timeout_seconds', DEFAULT_FLUSH_TIMEOUT)}s"
    )

    verdict_cfg = config.get("verdicts") or {}
    if not verdict_cfg.get("public_key", "").strip():
        print("WARN EDR verdicts are off; set the key with --set-verdict-key")
    else:
        try:
            verdicts.load_public_key(verdict_cfg["public_key"])
            print(f"OK   EDR verdicts from topic "
                  f"{verdict_cfg.get('topic') or verdicts.DEFAULT_TOPIC}")
        except (ImportError, verdicts.VerdictError) as exc:
            print(f"FAIL EDR verdicts: {exc}")
            return 1

    if not LIEF_AVAILABLE:
        print("FAIL LIEF is not importable; PE analysis cannot run")
        return 1
    try:
        print(f"OK   LIEF {lief.__version__}")
    except AttributeError:
        print("OK   LIEF (version unknown)")

    if _MAGIC_AVAILABLE:
        print("OK   python-magic (libmagic loaded)")
    elif magic is not None:
        print("WARN python-magic is installed but libmagic failed to load "
              "(on Windows install python-magic-bin)")
    else:
        print("WARN python-magic is not installed; MIME pre-filter disabled")

    if psutil is None:
        print("WARN psutil is not installed; process metrics unavailable")
    else:
        print(f"OK   psutil {psutil.__version__}")

    api_cfg = config.get("api") or {}
    if api_cfg.get("enabled", True):
        api_host = str(api_cfg.get("host", DEFAULT_API_HOST))
        api_port = int(api_cfg.get("port", DEFAULT_API_PORT))
        print(f"OK   agent API: http://{api_host}:{api_port} (read-only, no auth)")
        if not AgentApiServer._is_loopback(api_host):
            print(f"WARN the agent API is reachable beyond loopback ({api_host}); "
                  f"allow only the panel's address in the firewall")
    else:
        print("OK   agent API disabled")

    try:
        import confluent_kafka
        from confluent_kafka import Producer
        from confluent_kafka.admin import AdminClient
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL confluent-kafka runtime: {exc}")
        LOG.exception("confluent-kafka runtime check failed")
        return 1
    print(
        f"OK   confluent-kafka {confluent_kafka.version()[0]} "
        f"(librdkafka {confluent_kafka.libversion()[0]})"
    )

    brokers = config["kafka"]["bootstrap_servers"]
    topic = config["kafka"]["topic"]
    print(f"     bootstrap servers: {brokers}")
    print(f"     topic: {topic}")

    kafka_settings = dict(config["kafka"].get("producer_config", {}))
    kafka_settings["bootstrap.servers"] = brokers
    kafka_settings.setdefault("client.id", f"daorcs-selftest-{platform.node()}")
    kafka_settings.setdefault("socket.timeout.ms", 5000)
    kafka_settings.setdefault("request.timeout.ms", 5000)
    try:
        producer = Producer(kafka_settings)
        admin = AdminClient(kafka_settings)
        metadata = admin.list_topics(timeout=6)
    except Exception as exc:  # noqa: BLE001
        print(f"WARN broker is not reachable: {exc}")
        print("     The agent will keep retrying. Start the broker, then rerun")
        print("     this check or restart the DaOrcsEndpointAgent service.")
        print("FAIL connection test (broker offline)")
        return 2

    broker_ids = sorted(metadata.brokers.keys())
    print(
        f"OK   broker answered: {len(broker_ids)} broker(s) "
        f"(id {', '.join(str(item) for item in broker_ids)})"
    )
    if topic in metadata.topics:
        partitions = len(metadata.topics[topic].partitions)
        print(f"OK   topic '{topic}' exists ({partitions} partition(s))")
    else:
        auto = config["kafka"].get("producer_config", {}).get(
            "allow.auto.create.topics", True
        )
        print(f"WARN topic '{topic}' does not exist yet; it will be created on "
              f"first publish (auto-create={auto})")

    if produce_test:
        try:
            producer.produce(
                topic,
                key=b"daorcs-selftest",
                value=json.dumps({
                    "event": "agent_selftest",
                    "agent_version": VERSION,
                    "host": platform.node(),
                    "checked_at": _utc_now(),
                }).encode("utf-8"),
            )
            remaining = producer.flush(10)
            if remaining:
                raise TimeoutError(f"{remaining} message(s) not delivered")
            print("OK   test message delivered to the topic")
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL test message: {exc}")
            return 2

    print("OK   connection test passed")
    return 0


def _run_windows_service() -> int:
    log_path = _configure_bootstrap_logging()
    LOG.info(
        "DaOrcs endpoint agent %s service mode starting; log=%s",
        VERSION, log_path,
    )
    if os.name != "nt":
        raise RuntimeError("The Windows service mode is only available on Windows")

    import servicemanager
    import win32service
    import win32serviceutil

    class DaOrcsEndpointAgentService(win32serviceutil.ServiceFramework):
        _svc_name_ = "DaOrcsEndpointAgent"
        _svc_display_name_ = "DaOrcs Endpoint Agent"
        _svc_description_ = (
            "Monitors configured folders and publishes PE samples to Kafka."
        )

        def __init__(self, args):
            super().__init__(args)
            self.stop_event = threading.Event()

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            self.stop_event.set()

        def SvcDoRun(self):
            try:
                _run_agent(DEFAULT_CONFIG, stop_event=self.stop_event,
                           service=True)
            except Exception as exc:  # noqa: BLE001
                LOG.error("Endpoint agent service stopped with an error: %s", exc)
                LOG.error("%s", traceback.format_exc())
                raise

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(DaOrcsEndpointAgentService)
    servicemanager.StartServiceCtrlDispatcher()
    return 0


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv == ["--service"]:
        try:
            return _run_windows_service()
        except Exception as exc:  # noqa: BLE001
            _configure_bootstrap_logging()
            LOG.error("Could not run the Windows service: %s", exc)
            LOG.error("%s", traceback.format_exc())
            return 1

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--once", action="store_true",
                        help="scan once and exit; useful for VM validation")
    parser.add_argument("--self-test", action="store_true",
                        help="check config, runtime and broker reachability")
    parser.add_argument("--produce-test", action="store_true",
                        help="with --self-test, also publish one test record")
    parser.add_argument("--set-verdict-key", metavar="KEY",
                        help="store the EDR's public key in the configuration")
    parser.add_argument("--test-notification", action="store_true",
                        help="show a test message on the logged-in user's desktop")
    parser.add_argument("--release-isolation", action="store_true",
                        help="open the network again after the EDR isolated this PC")
    parser.add_argument("--open", action="store_true",
                        help="show the agent's window: every file, and what became of it")
    args = parser.parse_args(raw_argv)
    if args.open:
        return window.open_window(args.config)
    if args.release_isolation:
        return _release_isolation()
    if args.test_notification:
        shown = notify_user("DaOrcs Endpoint Agent",
                            "Notifications work. You will see ANALYZING, BLOCKED, "
                            "SAFE or RELEASED here.")
        print("OK   message shown" if shown
              else "FAIL no message shown; is anyone logged in to the desktop?")
        return 0 if shown else 1
    if args.set_verdict_key:
        return _set_verdict_key(args.config, args.set_verdict_key)
    if args.self_test:
        return _self_test(args.config, produce_test=args.produce_test)
    try:
        return _run_agent(args.config, once=args.once)
    except KeyboardInterrupt:
        LOG.info("Stopping endpoint agent")
        return 0
    except (ValueError, ImportError, OSError, RuntimeError) as exc:
        _configure_bootstrap_logging()
        LOG.error("%s", exc)
        LOG.error("%s", traceback.format_exc())
        return 1


if __name__ == "__main__":
    sys.exit(main())