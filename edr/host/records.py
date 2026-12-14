"""What the endpoints report, stored next to the received samples.

    inbox/<sha256>.json            one record per file, with every PC that has it
    inbox/endpoints/agents.json    the agents heard from, and whether they are isolated
    inbox/endpoints/alerts.json    suspicious programs seen running, newest last
    inbox/endpoints/commands.json  what was asked of an agent, and its answer

The receiver, a running analysis and the console all change these files, so
every change is a read-modify-write under one lock. Writing back a copy read
minutes earlier used to lose a verdict sent in between.

Kafka does not say who sent a message, so everything stored here is a claim by
an endpoint. It is shown to the operator; nothing is decided from it.
"""
import json
import os
import re
import time
from contextlib import contextmanager
from pathlib import Path

SHA256_RE = re.compile(r"[0-9a-f]{64}")
AGENT_ID = re.compile(r"[0-9a-f]{16,64}")
OUTCOMES = ("quarantined", "restored", "not_present", "failed")
MAX_SIGHTINGS, MAX_AGENTS, MAX_ALERTS, MAX_COMMANDS = 200, 1000, 500, 200


def atomic_json(path: Path, payload) -> None:
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    for attempt in range(20):
        try:
            temp.replace(path)
            return
        except PermissionError:             # Windows: somebody is reading it right now
            if attempt == 19:
                raise
            time.sleep(0.05)


def load(path, default):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


@contextmanager
def locked(inbox_dir, timeout=20):
    """One writer at a time, across processes. Windows drops the lock if the holder dies."""
    path = Path(inbox_dir) / ".records.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    with open(path, "a+b") as handle:
        while True:
            try:
                handle.seek(0)
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError("the intake records are locked by another program") from None
                time.sleep(0.02)
        yield                               # closing the file drops the lock


def update(inbox_dir, sha256, change):
    """Apply ``change(record)`` to the newest version of a record. None if there is none."""
    path = Path(inbox_dir) / (str(sha256) + ".json")
    if not SHA256_RE.fullmatch(str(sha256)):
        return None
    with locked(inbox_dir):
        record = load(path, {})
        if record.get("sha256") != sha256:
            return None
        change(record)
        atomic_json(path, record)
        return record


def update_shared(inbox_dir, name, default, change):
    path = Path(inbox_dir) / "endpoints" / (name + ".json")
    with locked(inbox_dir):
        path.parent.mkdir(exist_ok=True)
        value = load(path, default)
        value = change(value)
        atomic_json(path, value)
        return value


def agents(inbox_dir) -> dict:
    return load(Path(inbox_dir) / "endpoints" / "agents.json", {})


def alerts(inbox_dir) -> list:
    return load(Path(inbox_dir) / "endpoints" / "alerts.json", [])


def commands(inbox_dir) -> list:
    return load(Path(inbox_dir) / "endpoints" / "commands.json", [])


def _text(value, limit=200):
    if value is None:
        return None
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(value))[:limit]


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _agent_id(message):
    value = message.get("agent_id")
    if not isinstance(value, str) or not AGENT_ID.fullmatch(value):
        raise ValueError("invalid agent id")
    return value


def add_sighting(inbox_dir, sha256, message):
    """Another PC downloaded a file that is already here."""
    agent_id = message.get("agent_id")
    entry = {"host": _text(message.get("host")), "username": _text(message.get("username")),
             "file_name": _text(message.get("file_name")),
             "agent_id": agent_id if isinstance(agent_id, str) and AGENT_ID.fullmatch(agent_id) else None,
             "first_seen": time.time()}

    def change(record):
        seen = record.setdefault("sightings", [])
        same = next((s for s in seen if (s.get("agent_id"), s.get("host")) ==
                     (entry["agent_id"], entry["host"])), None)
        # An agent repeats a whole upload after an outage, so this is one PC, not one download.
        if same is None and len(seen) < MAX_SIGHTINGS:
            seen.append(entry)
    return update(inbox_dir, sha256, change)


def machines(record) -> list:
    """Every PC this file was seen on, the first one first."""
    found, seen = [], set()
    first = {"host": record.get("host"), "username": record.get("username"),
             "agent_id": record.get("agent_id"), "file_name": record.get("file_name"),
             "first_seen": record.get("received_at")}
    for item in [first, *(record.get("sightings") or [])]:
        # Agents before 0.11 send no id; the same PC must not be listed twice after an update.
        key = item.get("host") or item.get("agent_id")
        if key in seen:
            if item.get("agent_id"):
                old = next(f for f in found if (f.get("host") or f.get("agent_id")) == key)
                if old.get("agent_id") in (None, item["agent_id"]):
                    old["agent_id"] = item["agent_id"]
                    continue
            else:
                continue
        seen.add(key)
        found.append(dict(item))
    return found


# ---------------------------------------------------------------------------
# Messages from the agents
# ---------------------------------------------------------------------------

def _seen_agent(inbox_dir, message, **extra):
    agent_id = _agent_id(message)

    def change(known):
        if agent_id not in known and len(known) >= MAX_AGENTS:
            del known[min(known, key=lambda k: known[k].get("last_seen") or 0)]
        entry = known.setdefault(agent_id, {"first_seen": time.time()})
        entry.update({"host": _text(message.get("host")), "last_seen": time.time(), **extra})
        if message.get("agent_version"):
            entry["version"] = _text(message.get("agent_version"), 40)
        return known
    update_shared(inbox_dir, "agents", {}, change)
    return agent_id


def agent_status(inbox_dir, message):
    search = message.get("search")
    if isinstance(search, dict):
        search = {"running": search.get("running") is True, "files": _number(search.get("files")),
                  "finished_at": _number(search.get("finished_at"))}
    else:
        search = None                       # an agent before 0.12, or the search is off
    _seen_agent(inbox_dir, message, isolated=message.get("isolated") is True,
                watching=message.get("watching") is True, search=search)


def verdict_result(inbox_dir, message):
    """What an agent did with a verdict: the only proof that a block took effect."""
    outcome, verdict = message.get("outcome"), message.get("verdict")
    if outcome not in OUTCOMES or verdict not in ("malicious", "benign"):
        raise ValueError("invalid verdict result")
    agent_id = _seen_agent(inbox_dir, message)

    def change(record):
        results = record.setdefault("endpoints", {})
        if agent_id in results or len(results) < MAX_AGENTS:
            results[agent_id] = {
                "host": _text(message.get("host")), "outcome": outcome, "verdict": verdict,
                "decided_at": _number(message.get("decided_at")), "at": time.time(),
                "detail": _text(message.get("detail"))}

    def listed(known):
        if message.get("sha256") in known:
            change(known[message["sha256"]])
        return known
    if message.get("sha256") in load(Path(inbox_dir) / "endpoints" / "blocklist.json", {}):
        update_shared(inbox_dir, "blocklist", {}, listed)
    return update(inbox_dir, message.get("sha256"), change)


def endpoint_alert(inbox_dir, message):
    agent_id = _seen_agent(inbox_dir, message)
    process = message.get("process") if isinstance(message.get("process"), dict) else {}
    alert = {
        "id": _text(message.get("id"), 64) or f"{time.time():.6f}", "agent_id": agent_id,
        "host": _text(message.get("host")), "at": time.time(),
        "rule": _text(message.get("rule"), 60), "description": _text(message.get("description")),
        "severity": "high" if message.get("severity") == "high" else "medium",
        "action": _text(message.get("action"), 40),
        "process": {"pid": _number(process.get("pid")), "started": _number(process.get("started")),
                    "name": _text(process.get("name")), "path": _text(process.get("path"), 500),
                    "command": _text(process.get("command"), 1000),
                    "user": _text(process.get("user")), "parent": _text(process.get("parent")),
                    "sha256": process.get("sha256") if SHA256_RE.fullmatch(
                        str(process.get("sha256"))) else None},
    }

    def change(known):
        if any(item.get("id") == alert["id"] for item in known):
            return known
        return (known + [alert])[-MAX_ALERTS:]
    update_shared(inbox_dir, "alerts", [], change)


def dismiss_alert(inbox_dir, alert_id):
    update_shared(inbox_dir, "alerts", [],
                   lambda known: [a for a in known if a.get("id") != alert_id])


def add_command(inbox_dir, command):
    update_shared(inbox_dir, "commands", [],
                   lambda known: (known + [{**command, "state": "sent"}])[-MAX_COMMANDS:])


def drop_command(inbox_dir, command_id):
    update_shared(inbox_dir, "commands", [],
                   lambda known: [c for c in known if c.get("id") != command_id])


def command_result(inbox_dir, message):
    agent_id = _seen_agent(inbox_dir, message)

    def change(known):
        for item in known:
            if item.get("id") == message.get("id") and item.get("agent_id") == agent_id:
                item.update(state="done" if message.get("ok") is True else "failed",
                            detail=_text(message.get("detail")), answered_at=time.time())
        return known
    update_shared(inbox_dir, "commands", [], change)


HANDLERS = {"agent_status": agent_status, "verdict_result": verdict_result,
            "endpoint_alert": endpoint_alert, "command_result": command_result}
