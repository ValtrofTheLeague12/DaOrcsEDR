"""The window in which the user of this PC sees what the agent did with each file.

The service has no desktop, so the window is a page that the service offers to
this PC only: it listens on 127.0.0.1 and is opened by ``DaOrcsAgent.exe --open``
(the Start menu and desktop shortcut) as an app window. It shows and changes
nothing: releasing a file stays the decision of the EDR.
"""
from __future__ import annotations

import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from flask import Flask, Response, abort, jsonify, request

LOG = logging.getLogger("ia_endpoint_agent")
DEFAULT_PORT = 8788
PAGE = Path(__file__).with_name("window.html")
LIMIT = 500
BACKUPS = 3                                 # older detections logs that are read too

# What happened, for the history of one file. Times come with the record.
STEPS = {
    "sample_detected": "Found",
    "download_alert": "Looked suspicious",
    "verdict_blocked": "Found here while it was already blocked",
    "verdict_released": "Put back in its folder",
    "blocklist_found": "Found while searching for blocked files",
}


_read: dict[str, tuple[tuple, list[dict[str, Any]]]] = {}       # the page asks every few seconds


def _records(path: Path) -> list[dict[str, Any]]:
    """The detections log with its rotated parts, oldest first."""
    found = []
    names = [f"{path}.{n}" for n in range(BACKUPS, 0, -1)] + [str(path)]
    version = tuple((s.st_mtime_ns, s.st_size) if (s := _stat(name)) else None for name in names)
    known = _read.get(str(path))
    if known and known[0] == version:
        return known[1]
    for name in names:
        try:
            with open(name, encoding="utf-8", errors="replace") as stream:
                lines = stream.readlines()
        except OSError:
            continue
        for line in lines:
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if isinstance(item, dict):
                found.append(item)
    _read[str(path)] = (version, found)
    return found


def _stat(name: str) -> os.stat_result | None:
    try:
        return os.stat(name)
    except OSError:
        return None


def _tables(path: Path) -> tuple[list, dict, list]:
    """Sent files, verdicts and quarantined files. Empty before the first scan."""
    try:
        db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return [], {}, []
    try:
        sent = db.execute("SELECT path, size, sha256, sent_at FROM sent_files").fetchall()
        verdicts = {row[0]: {"verdict": row[1], "at": row[2], "reason": row[3]} for row in db.execute(
            "SELECT sha256, verdict, decided_at, reason FROM verdicts")}
        stored = db.execute("SELECT sha256, original_path, quarantined_at, stored_path FROM quarantined").fetchall()
        return sent, verdicts, stored
    except sqlite3.Error as exc:
        LOG.debug("The window could not read the state: %s", exc)
        return [], {}, []
    finally:
        db.close()


def _status(item: dict[str, Any], verdict: str | None) -> tuple[str, str]:
    """(group, words) for one file. The group is a filter of the page."""
    if item["held"]:
        return ("blocked", "Blocked") if verdict == "malicious" else ("waiting", "On hold until it is checked")
    if verdict == "malicious":
        return ("blocked", "Blocked, but still on this PC") if item["present"] else ("blocked", "Blocked, no longer here")
    if verdict == "benign":
        return "safe", "Safe"
    if item["sent"]:
        return "waiting", "Being checked"
    if item["queued"]:
        return ("waiting", "Waiting to be sent") if item["present"] else ("noted", "Not checked, no longer here")
    return "noted", "Suspicious, not sent"


def files(state_file: Path, detections_file: Path) -> dict[str, Any]:
    """Every file the agent dealt with, the newest first, and programs it warned about."""
    sent, decided, stored = _tables(state_file)
    found: dict[tuple[str, str], dict[str, Any]] = {}
    programs = []

    def entry(path: str, sha256: str) -> dict[str, Any]:
        return found.setdefault((path.lower(), sha256), {
            "name": path.replace("/", "\\").rsplit("\\", 1)[-1], "path": path, "sha256": sha256, "size": None,
            "score": None, "reasons": [], "origin": None, "held": False, "sent": False, "queued": False, "steps": []})

    for record in _records(detections_file):
        at, event = record.get("detected_at"), record.get("event")
        if event == "program_alert":
            process = record.get("process") or {}
            programs.append({"at": at, "name": process.get("name"), "path": process.get("path"),
                             "command": str(process.get("command") or "")[:500], "pid": process.get("pid"),
                             "what": record.get("description"), "ended": record.get("action") == "ended"})
            continue
        path, sha256 = record.get("file_path"), record.get("sha256")
        if not path or not sha256 or event not in STEPS:
            continue
        item = entry(str(path), str(sha256))
        item["size"] = record.get("file_size")
        if isinstance(record.get("risk_score"), int):
            item["score"] = record["risk_score"]
            item["reasons"] = [str(r.get("detail") or r.get("rule")) for r in record.get("reasons") or []
                               if isinstance(r, dict)][:12]
            origin = record.get("origin")
            item["origin"] = str(origin.get("url") or "").strip("\0 ") or None if isinstance(origin, dict) else None
        item["queued"] = item["queued"] or event == "sample_detected"
        words = "Seen again" if record.get("repeat") else STEPS[event]
        if not item["steps"] or item["steps"][-1]["what"] != words:
            item["steps"].append({"at": at, "what": words})
    for path, size, sha256, at in sorted(sent, key=lambda row: str(row[3]), reverse=True):
        item = entry(path, sha256)
        if item["sent"]:
            continue                        # the same content saved again
        item.update(sent=True, size=item["size"] or size)
        item["steps"].append({"at": at, "what": "Sent for checking"})
    for sha256, path, at, _stored in stored:
        item = entry(path, sha256)
        item["held"] = True
        item["steps"].append({"at": at, "what": "Moved to quarantine"})

    result = []
    for item in found.values():
        verdict = decided.get(item["sha256"]) or {}
        item["present"] = not item["held"] and os.path.isfile(item["path"])
        item["group"], item["status"] = _status(item, verdict.get("verdict"))
        item["why"] = verdict.get("reason") or None
        if verdict:
            at = datetime.fromtimestamp(verdict["at"], timezone.utc).isoformat()
            item["steps"].append({"at": at, "what": "Found malicious" if verdict["verdict"] == "malicious" else "Found safe"})
        item["steps"].sort(key=lambda step: str(step["at"]))
        item["at"] = item["steps"][-1]["at"] if item["steps"] else None
        result.append(item)
    result.sort(key=lambda item: str(item["at"]), reverse=True)
    counts: dict[str, int] = {}
    for item in result:
        counts[item["group"]] = counts.get(item["group"], 0) + 1
    programs.reverse()
    return {"files": result[:LIMIT], "total": len(result), "counts": counts, "programs": programs[:100]}


def build_app(
    status: Callable[[], dict[str, Any]], state_file: Path, detections_file: Path, port: int,
) -> Flask:
    app = Flask(__name__)

    @app.before_request
    def this_pc_only():
        # The address check stops other PCs; the name check stops a website that points its
        # own name at 127.0.0.1 to read this list.
        if request.remote_addr != "127.0.0.1" or request.host not in (
                f"127.0.0.1:{port}", f"localhost:{port}"):
            abort(403)

    @app.after_request
    def headers(answer: Response) -> Response:
        answer.headers["Cache-Control"] = "no-store"
        answer.headers["X-Content-Type-Options"] = "nosniff"
        answer.headers["X-Frame-Options"] = "DENY"
        answer.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
            "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'")
        return answer

    @app.get("/")
    def page():
        return Response(PAGE.read_text(encoding="utf-8"), mimetype="text/html")

    @app.get("/data")
    def data():
        return jsonify({"pc": status(), **files(state_file, detections_file)})

    return app


class WindowServer:
    """Always on 127.0.0.1, whatever address the heartbeat API uses."""

    def __init__(self, app: Flask, port: int):
        self._app, self.port = app, port
        self._server: Any = None

    def start(self) -> bool:
        try:
            from werkzeug.serving import make_server
            self._server = make_server("127.0.0.1", self.port, self._app, threaded=True)
        except (OSError, SystemExit) as exc:
            LOG.error("The agent's window could not use port %s: %s", self.port, exc)
            return False
        threading.Thread(target=self._server.serve_forever, name="daorcs-window", daemon=True).start()
        LOG.info("The agent's window is at http://127.0.0.1:%s (this PC only)", self.port)
        return True

    def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.shutdown()
            server.server_close()


def settings(config: dict[str, Any]) -> tuple[bool, int]:
    part = config.get("window") or {}
    return bool(part.get("enabled", True)), int(part.get("port") or DEFAULT_PORT)


def _edge() -> str | None:
    for root in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        path = Path(os.environ.get(root, "C:\\")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if path.is_file():
            return str(path)
    return None


def _wait_for(address: str, seconds: float = 25) -> None:
    """The service needs some seconds after an installation or a restart."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    until = time.monotonic() + seconds
    while True:
        try:
            opener.open(address, timeout=5).close()
            return
        except OSError:
            if time.monotonic() > until:
                raise
            time.sleep(1)


def open_window(config_path: Path) -> int:
    """Show the window to the person at the desktop."""
    try:
        config = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        config = {}
    enabled, port = settings(config if isinstance(config, dict) else {})
    address = f"http://127.0.0.1:{port}/"
    try:
        if not enabled:
            raise OSError("switched off in agent.json")
        _wait_for(address)
    except OSError as exc:
        text = ("The DaOrcs agent is not answering.\n\nIts Windows service may be stopped or still "
                f"starting. Try again in a minute.\n\n({exc})")
        if sys.platform == "win32":
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, text, "DaOrcs", 0x30)
        print(text)
        return 1
    edge = _edge()
    if edge:
        subprocess.Popen([edge, f"--app={address}", "--window-size=1120,780"], close_fds=True)
    else:
        os.startfile(address)               # noqa: S606 - our own address, in the default browser
    return 0
