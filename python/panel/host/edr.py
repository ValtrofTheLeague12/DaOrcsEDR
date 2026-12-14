"""The EDR queue, its runs and its sandbox, for the console.

This module decides nothing about a sample. It reads what the EDR wrote
(``edr.host.status``) and starts the same command an operator would type
(``python -m edr.host.bridge ...``) in its own process, so a run survives a
console restart and the terminal and the page can never behave differently.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from ..artifacts import cti_share
from ..core import config
from . import edr_settings

if str(config.REPO) not in sys.path:
    sys.path.insert(0, str(config.REPO))

from edr.config import ConfigError, get_vm_profile, load_config  # noqa: E402
from edr.host import blocklist, iocs, mitre, records, status as edr_status, verdicts  # noqa: E402
from edr.host.results import RESULTS  # noqa: E402
from edr.host.vm_manager import free_memory_mb, missing_vm  # noqa: E402

VERDICTS = ("malicious", "benign")
MIN_SECONDS, MAX_SECONDS = 10, 3600
LOG_LINES = 400
VERDICT_TIMEOUT = 60
BLOCKLIST_SHOWN, BLOCKLIST_TEXT = 300, 1024 * 1024
ONLINE_SECONDS = 180            # an agent reports every minute
_SHA = re.compile(r"[0-9a-f]{64}")
_STEP = re.compile(r"\] (\w+) (?:\{.*)?$")
# Flags only exist on Windows; the console is a Windows program, its tests are not.
_NEW_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
_NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_lock = threading.Lock()
_job: dict | None = None
_receiver = {"checked": 0.0, "running": None}


class EdrError(Exception):
    """A request this module refuses, with an HTTP status for the route."""

    def __init__(self, message: str, code: str, status: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def _config() -> dict:
    try:
        return load_config(config.REPO / "edr" / "config.yaml")
    except (ConfigError, OSError, ValueError) as exc:
        raise EdrError(f"edr/config.yaml cannot be used: {exc}", "config", 500) from exc


def _folder(value: str) -> Path:
    return (config.REPO / value).resolve()


def public_key() -> str | None:
    """The key with which an agent checks our decisions. It is not a secret."""
    try:
        return verdicts.public_text(verdicts.load_key(_config()["verdicts"]["private_key"]))
    except (ConfigError, KeyError, OSError, ValueError):
        return None


def _bridge(*args: str) -> list[str]:
    return [sys.executable, "-u", "-m", "edr.host.bridge", "--config",
            str(config.REPO / "edr" / "config.yaml"), *args]


# ---------------------------------------------------------------------------
# What is running
# ---------------------------------------------------------------------------

def _receiver_pids() -> list[int]:
    out = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Where-Object "
         "{ $_.CommandLine -match 'edr\\.host\\.bridge.* consume' } | "
         "ForEach-Object { $_.ProcessId }"],
        capture_output=True, text=True, timeout=15, creationflags=_NO_WINDOW)
    return [int(line) for line in out.stdout.split()]


def _receiver_running() -> bool | None:
    """Whether `bridge consume` runs anywhere on this PC. Cached: asking is slow."""
    if os.name != "nt":
        return None
    if time.monotonic() - _receiver["checked"] > 15 or _receiver["running"] is None:
        try:
            _receiver["running"] = bool(_receiver_pids())
        except (OSError, subprocess.SubprocessError, ValueError):
            _receiver["running"] = None
        _receiver["checked"] = time.monotonic()
    return _receiver["running"]


def _list_vms(exe: str, what: str) -> str | None:
    for candidate in (exe, str(config.VBOXMANAGE)):
        try:
            return subprocess.run([candidate, "list", what], capture_output=True, text=True,
                                  timeout=10, check=True, creationflags=_NO_WINDOW).stdout
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def _sandbox_missing(profile: dict) -> str | None:
    if profile["backend"] != "virtualbox":
        return None
    listing = _list_vms(profile.get("vboxmanage_path", "VBoxManage"), "vms")
    return None if listing is None else missing_vm(listing, profile["name"])


def _reachable(address: str) -> bool:
    host, _, port = address.split(",")[0].strip().rpartition(":")
    try:
        with socket.create_connection((host, int(port)), timeout=1.5):
            return True
    except (OSError, ValueError):
        return False


def _job_view() -> dict | None:
    with _lock:
        job = dict(_job) if _job else None
    if not job:
        return None
    process, path = job.pop("process"), job.pop("log_path")
    code = process.poll()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    steps = [m.group(1) for m in map(_STEP.search, lines) if m]
    job.update(
        state="running" if code is None else "done" if code == 0
        else "stopped" if job["stopping"] else "error",
        exit_code=code, lines=lines[-LOG_LINES:], step=steps[-1] if steps else "static",
        elapsed=round((time.time() if code is None else max(path.stat().st_mtime, job["started_at"])
                       if path.exists() else time.time()) - job["started_at"], 1))
    return job


def _reason(value: object) -> str:
    """One reason as text; the agent sends objects, older ones sent strings."""
    if isinstance(value, dict):
        value = value.get("detail") or value.get("message") or value.get("description") \
            or value.get("code") or "unknown"
    return str(value)


def _confirmations(record: dict, agents: dict) -> list[dict]:
    """What each agent did with the current verdict. Sent is not the same as done."""
    verdict = record.get("verdict")
    if not verdict:
        return []
    results, found = record.get("endpoints") or {}, []
    for agent_id in {**agents, **results}:
        result = results.get(agent_id) or {}
        # An answer to an earlier decision says nothing about this one.
        current = (result.get("verdict") == verdict.get("verdict")
                   and (result.get("decided_at") or 0) >= (verdict.get("decided_at") or 0) - 0.001)
        agent = agents.get(agent_id) or {}
        found.append({
            "agent_id": agent_id, "host": agent.get("host") or result.get("host"),
            "outcome": result["outcome"] if current else "waiting",
            "detail": result.get("detail") if current else None,
            "online": _online(agent)})
    return sorted(found, key=lambda r: (r["host"] or "").lower())


def _online(agent: dict) -> bool:
    return time.time() - (agent.get("last_seen") or 0) < ONLINE_SECONDS


def _orders(inbox: Path) -> list[dict]:
    """The latest commands, newest first. One nobody answered in time has expired."""
    found = []
    for item in records.commands(inbox)[-100:]:
        state = item.get("state")
        if state == "sent" and time.time() > (item.get("expires_at") or 0):
            state = "expired"
        found.append({key: item.get(key) for key in
                      ("id", "agent_id", "host", "action", "pid", "issued_at", "detail")}
                     | {"state": state})
    return found[::-1]


def snapshot() -> dict:
    cfg = _config()
    inbox = _folder(cfg["intake"]["inbox_dir"])
    runs = edr_status.runs(_folder(cfg["run"]["evidence_dir"]))
    # Once per file, not once per analysis: they are the largest part of the answer.
    findings: dict = {}
    intel: dict = {}
    checks: dict = {}
    emulated: dict = {}
    threats = {sha256: edr_status.threat(runs, sha256) for sha256 in {r["sha256"] for r in runs}}
    for run in runs:
        static = run["scores"]["static"]
        for name, kept in (("file_checks", checks), ("emulation", emulated)):
            part = static.pop(name, None)
            # A step that was skipped never hides an older result.
            if part and (part.get("status") != "skipped" or run["sha256"] not in kept) \
                    and kept.get(run["sha256"], {"status": "skipped"}).get("status") == "skipped":
                kept[run["sha256"]] = part
        run["scores"]["dynamic"].pop("signals", None)
        heard = run["scores"]["static"].pop("threat_intel", None)
        # The newest answer; a failed lookup never hides an older good one.
        if heard and intel.get(run["sha256"], {}).get("status") != "complete":
            if heard["status"] == "complete" or run["sha256"] not in intel:
                intel[run["sha256"]] = heard
        found = run["scores"]["static"].pop("findings", None)
        if found:
            findings.setdefault(run["sha256"], found)
    agents = records.agents(inbox)
    queue = []
    for record in edr_status.queue(inbox):
        mine = [r["id"] for r in runs if r["sha256"] == record["sha256"]]
        queue.append({
            "sha256": record["sha256"], "file_name": record.get("file_name"),
            "file_size": record.get("file_size"), "host": record.get("host"),
            "received_at": record.get("received_at"), "status": record.get("status"),
            "risk_score": (record.get("assessment") or {}).get("risk_score"),
            "reasons": [_reason(r) for r in (record.get("assessment") or {}).get("reasons") or []],
            "verdict": record.get("verdict"), "runs": mine,
            "machines": [{key: m.get(key) for key in ("host", "username", "first_seen")}
                         for m in records.machines(record)],
            "confirmations": _confirmations(record, agents),
            "auto": record.get("auto"), "findings": findings.get(record["sha256"]),
            "threat_intel": intel.get(record["sha256"]),
            "file_checks": checks.get(record["sha256"]),
            "emulation": emulated.get(record["sha256"]),
            "threat": threats.get(record["sha256"]),
        })
    blocked = blocklist.entries(inbox)
    names = {r["sha256"]: r["file_name"] for r in queue}
    sandbox = {"profile": cfg.get("active_vm"), "name": None, "error": None, "missing": None}
    minimum = reserve = None
    vms = None
    try:
        profile = get_vm_profile(cfg)
        sandbox["name"] = profile.get("name") or profile["profile_name"]
        minimum = int(profile.get("min_memory_mb", 2048))
        reserve = int(profile.get("host_reserve_mb", 768))
        sandbox["password_set"] = bool(profile.get("guest_password"))
        if profile["backend"] == "virtualbox":
            listing = _list_vms(profile.get("vboxmanage_path", "VBoxManage"), "runningvms")
            vms = None if listing is None else re.findall(r'^"(.+)" \{', listing, re.M)
            if vms is not None and sandbox["name"] not in vms:
                sandbox["missing"] = _sandbox_missing(profile)
    except ConfigError as exc:
        sandbox["error"] = str(exc)
    sandbox["running"] = None if vms is None else sandbox["name"] in vms
    broker = cfg["intake"]["kafka"]["bootstrap_servers"]
    return {
        "queue": queue, "runs": runs, "job": _job_view(), "sandbox": sandbox,
        "busy": any(r["status"] == "running" for r in runs),
        "other_vms": [v for v in vms or [] if v != sandbox["name"]],
        "memory": {"free_mb": free_memory_mb(),
                   "needed_mb": None if minimum is None else minimum + reserve},
        "receiver": {"running": _receiver_running()},
        "kafka": {"address": broker, "reachable": _reachable(broker)},
        "defaults": {"seconds": cfg["run"]["duration_seconds"],
                     "internet": bool(cfg["run"].get("internet", False))},
        "max_sample_bytes": cfg["intake"]["max_sample_bytes"],
        "verdicts_enabled": bool(cfg["verdicts"].get("enabled")),
        "commands_enabled": bool(cfg["verdicts"].get("enabled")
                                 and (cfg.get("commands") or {}).get("enabled")),
        "auto": {key: (cfg.get("auto") or {}).get(key) for key in
                 ("static_analysis", "release_trusted", "trusted_publishers",
                  "block_malicious", "release_known", "sandbox")},
        "blocklist": {"total": len(blocked), "entries": [
            {"sha256": sha256, "file_name": names.get(sha256),
             **{key: entry.get(key) for key in ("note", "added_at", "by")},
             "confirmations": _confirmations({"verdict": {
                 "verdict": "malicious", "decided_at": entry.get("decided_at")},
                 "endpoints": entry.get("endpoints")}, agents)}
            for sha256, entry in sorted(blocked.items(), key=lambda i: -(i[1].get("added_at") or 0))
            [:BLOCKLIST_SHOWN]]},
        "threat_intel_enabled": bool(cfg.get("static_analysis", {}).get("threat_intel")),
        "cti_server": cti_share.shared(config.REPO),
        "agents": sorted(({"id": key, "online": _online(value), **{
            name: value.get(name) for name in ("host", "version", "last_seen", "isolated", "watching", "search")}}
            for key, value in agents.items()), key=lambda a: (a["host"] or "").lower()),
        "alerts": records.alerts(inbox)[::-1],
        "commands": _orders(inbox),
    }


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

def _known(sha256: object, cfg: dict) -> dict:
    if not isinstance(sha256, str) or not _SHA.fullmatch(sha256):
        raise EdrError("that is not a sample id", "invalid-sample")
    for record in edr_status.queue(_folder(cfg["intake"]["inbox_dir"])):
        if record["sha256"] == sha256:
            return record
    raise EdrError("that sample is not in the queue", "unknown-sample", 404)


def _flag(body: dict, name: str, default: bool) -> bool:
    value = body.get(name, default)
    if not isinstance(value, bool):
        raise EdrError(f"{name} must be true or false", "invalid-option")
    return value


def analyse(body: dict) -> dict:
    """Start one analysis. The sandbox part needs an explicit `dynamic: true`."""
    global _job
    cfg = _config()
    record = _known(body.get("sha256"), cfg)
    dynamic = _flag(body, "dynamic", False)
    internet = _flag(body, "internet", False)
    seconds = body.get("seconds", cfg["run"]["duration_seconds"])
    if isinstance(seconds, bool) or not isinstance(seconds, int) \
            or not MIN_SECONDS <= seconds <= MAX_SECONDS:
        raise EdrError(f"seconds must be between {MIN_SECONDS} and {MAX_SECONDS}", "invalid-option")
    if dynamic and cfg.get("vms"):
        try:
            missing = _sandbox_missing(get_vm_profile(cfg))
        except ConfigError as exc:
            raise EdrError(str(exc), "sandbox", 409) from exc
        if missing:
            raise EdrError(f"The sandbox cannot be used: {missing}.", "sandbox", 409)
    args = ["process", record["sha256"], "--again"]
    args += ["--approve-dynamic", "--duration", str(seconds),
             "--internet" if internet else "--no-internet"] if dynamic else ["--static-only"]
    path = config.logs_dir() / "edr-job.log"
    with _lock:
        if _job and _job["process"].poll() is None:
            raise EdrError("another analysis is running; wait for it or stop it", "busy", 409)
        path.parent.mkdir(parents=True, exist_ok=True)
        # A file, not a pipe: the run must not die with the console.
        with open(path, "wb") as output:
            process = subprocess.Popen(
                _bridge(*args), cwd=config.REPO, stdin=subprocess.DEVNULL, stdout=output,
                stderr=subprocess.STDOUT, creationflags=_NEW_GROUP,
                env={**os.environ, "PYTHONUTF8": "1"})
        _job = {"process": process, "log_path": path, "sha256": record["sha256"],
                "file_name": record.get("file_name"), "dynamic": dynamic, "internet": internet,
                "seconds": seconds if dynamic else None, "started_at": time.time(),
                "stopping": False}
    return {"ok": True}


def stop() -> dict:
    """Ask the run to stop. It still saves its evidence and cleans the sandbox."""
    with _lock:
        if not _job or _job["process"].poll() is not None:
            raise EdrError("no analysis is running", "not-running", 409)
        if _job["stopping"]:
            return {"ok": True}         # a second signal would interrupt the clean-up
        try:
            _job["process"].send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGINT))
        except OSError as exc:
            raise EdrError(f"the run could not be reached: {exc}", "stop-failed", 500) from exc
        _job["stopping"] = True
    return {"ok": True}


def _send(failed: str, *args: str, typed: str = "", timeout: int = VERDICT_TIMEOUT) -> dict:
    """Run one of the signing commands and wait for Kafka's answer."""
    try:
        done = subprocess.run(
            _bridge(*args), cwd=config.REPO, input=typed, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=timeout,
            creationflags=_NO_WINDOW, env={**os.environ, "PYTHONUTF8": "1"})
    except subprocess.TimeoutExpired as exc:
        raise EdrError(f"no answer from Kafka; the {failed} may not have been sent",
                       "timeout", 504) from exc
    if done.returncode:
        lines = (done.stderr or done.stdout).strip().splitlines()
        raise EdrError(lines[-1] if lines else f"the {failed} was not sent", "not-sent", 502)
    return {"ok": True, "output": done.stdout}


def _order(*args: str) -> dict:
    _send("command", *args)
    return {"ok": True}


def _alert(cfg: dict, alert_id: object) -> dict:
    for alert in records.alerts(_folder(cfg["intake"]["inbox_dir"])):
        if isinstance(alert_id, str) and alert.get("id") == alert_id:
            return alert
    raise EdrError("that alert is not there any more", "unknown-alert", 404)


def command(body: dict) -> dict:
    """End the program of one alert, or cut or open the network of one PC.

    The process comes from the stored alert and never from the request, so the
    page can only end what the operator was shown.
    """
    cfg, action = _config(), body.get("action")
    if action == "kill":
        alert = _alert(cfg, body.get("alert_id"))
        process = alert.get("process") or {}
        if not process.get("pid") or not process.get("started"):
            raise EdrError("the alert does not say which process it was", "unknown-process")
        return _order("command", alert["agent_id"], "kill",
                     f"--pid={int(process['pid'])}", f"--started={process['started']!r}")
    if action not in ("isolate", "release"):
        raise EdrError("action must be kill, isolate or release", "invalid-action")
    agent_id = body.get("agent_id")
    if agent_id not in records.agents(_folder(cfg["intake"]["inbox_dir"])):
        raise EdrError("that PC has not reported to this EDR", "unknown-agent", 404)
    return _order("command", agent_id, action)


def dismiss(body: dict) -> dict:
    """Take an alert off the list once somebody has looked at it."""
    cfg = _config()
    records.dismiss_alert(_folder(cfg["intake"]["inbox_dir"]), _alert(cfg, body.get("id"))["id"])
    return {"ok": True}


def decide(body: dict) -> dict:
    """Sign and send the operator's verdict to every endpoint."""
    record = _known(body.get("sha256"), _config())
    verdict, reason = body.get("verdict"), body.get("reason", "")
    if verdict not in VERDICTS:
        raise EdrError("verdict must be malicious or benign", "invalid-verdict")
    if not isinstance(reason, str) or len(reason) > 300:
        raise EdrError("the reason must be text of at most 300 characters", "invalid-reason")
    _send("verdict", "verdict", f"--reason={reason.strip()}", record["sha256"], verdict)
    return {"ok": True}


def change_blocklist(body: dict) -> dict:
    """Block pasted hashes on every PC, or allow one again."""
    action = body.get("action")
    if action == "remove":
        sha256 = body.get("sha256")
        if not isinstance(sha256, str) or not _SHA.fullmatch(sha256):
            raise EdrError("that is not a SHA-256 hash", "invalid-hash")
        _send("change", "blocklist", "remove", sha256)
        return {"ok": True}
    text = body.get("text")
    if action != "add" or not isinstance(text, str) or len(text) > BLOCKLIST_TEXT:
        raise EdrError("send the hashes as text, one per line", "invalid-blocklist")
    # Thousands of verdicts take longer than one.
    answer = _send("blocklist", "blocklist", "add", "-", typed=text, timeout=180)
    try:
        return {"ok": True, **json.loads(answer["output"].strip().splitlines()[-1])}
    except (ValueError, IndexError, TypeError) as exc:
        raise EdrError("the blocklist gave no clear answer; check the list", "unclear", 502) from exc


def upload(stream, file_name: str | None) -> dict:
    """Put a file chosen by hand into the queue. Nothing is run or analysed yet."""
    cfg = _config()
    inbox, limit = _folder(cfg["intake"]["inbox_dir"]), int(cfg["intake"]["max_sample_bytes"])
    inbox.mkdir(parents=True, exist_ok=True)
    name = re.sub(r"[^\w .()\[\]-]", "_", str(file_name or "").replace("\\", "/").split("/")[-1]).strip(" .")[:180]
    temp = inbox / f"upload-{os.getpid()}-{time.time_ns()}.tmp"
    digest, size = hashlib.sha256(), 0
    try:
        with open(temp, "wb") as target:
            while chunk := stream.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise EdrError(f"the file is larger than {limit // 2**20} MB", "too-large", 413)
                digest.update(chunk)
                target.write(chunk)
        if not size:
            raise EdrError("the file is empty", "empty-file")
        sha256 = digest.hexdigest()
        with records.locked(inbox):
            if not edr_status.record_path(inbox, sha256).is_file():
                os.replace(temp, edr_status.sample_path(inbox, sha256))
                records.atomic_json(edr_status.record_path(inbox, sha256), {
                    "sha256": sha256, "file_name": name or "file", "file_size": size,
                    "host": "added by hand", "username": "", "received_at": time.time(),
                    "status": "pending"})
    finally:
        temp.unlink(missing_ok=True)
    return {"ok": True, "sha256": sha256}


def _read(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def share(body: dict) -> dict:
    """Put one finished analysis on the CTI server, or take it off again."""
    cfg, run_id, on = _config(), body.get("run"), _flag(body, "on", True)
    root = _folder(cfg["run"]["evidence_dir"])
    run = next((r for r in edr_status.runs(root) if r["id"] == run_id), None)
    if run is None:
        raise EdrError("no such analysis", "unknown-run", 404)
    try:
        if not on:
            return cti_share.unshare(config.REPO, run_id)
        if run["status"] not in ("complete", "awaiting_approval"):
            raise EdrError("that analysis did not finish", "not-finished", 409)
        record = next((r for r in edr_status.queue(_folder(cfg["intake"]["inbox_dir"]))
                       if r["sha256"] == run["sha256"]), {})
        still, dynamic = run["scores"]["static"], run["scores"]["dynamic"]
        intel, verdict = still.get("threat_intel") or {}, record.get("verdict") or {}
        signature, found = still.get("signature") or {}, still.get("findings") or {}
        capa, folder = found.get("capa") or {}, root / run_id
        whole = _read(folder / "run.json")
        scores = whole.get("scores") or {}
        return cti_share.share(config.REPO, run_id, folder / RESULTS, {
            "file_name": run["file_name"], "file_sha256": run["sha256"],
            "file_size": record.get("file_size"), "analysed_at": run["started_at"],
            "sandbox_run": run["dynamic"], "internet": run["internet"],
            "static": {"score": still["score"], "label": still["label"]},
            "sandbox": {"score": dynamic["score"], "label": dynamic["label"],
                        "reason": dynamic["reason"]},
            "publisher": signature.get("signer") if signature.get("valid") else None,
            "threat_intel": {"verdict": intel.get("verdict"), "families": intel.get("families"),
                             "answers": intel.get("answers"),
                             "no_record": intel.get("no_record")} if intel.get("status") == "complete" else None,
            "techniques": mitre.short(mitre.collect(scores.get("static") or {}, scores.get("dynamic") or {})),
            "capabilities": [c["name"] for c in capa.get("capabilities") or []][:60],
            "behaviour": [s["description"] for s in dynamic.get("signals") or [] if s.get("description")]
            + [f["description"] for f in (still.get("file_checks") or {}).get("findings") or []],
            "threat": edr_status.threat([run], run["sha256"]),
            "indicators": iocs.collect(folder, whole, _read(folder / RESULTS / "network_report.json")),
            "decision": verdict.get("verdict"),
        })
    except cti_share.ShareError as exc:
        raise EdrError(str(exc), "not-shared", 409) from exc
    except OSError as exc:
        raise EdrError(f"the CTI server's folder cannot be written: {exc}", "not-shared", 500) from exc


def start_receiver(body: dict) -> dict:
    """Open the receiver in its own window, where it can be seen and closed.

    With ``restart`` the running one is ended first, so it reads its settings
    again. Nothing is lost: a message counts as read only once it is stored.
    """
    restart = _flag(body, "restart", False)
    _receiver["checked"] = 0.0
    if _receiver_running():
        if not restart:
            raise EdrError("the receiver is already running", "already-running", 409)
        for pid in _receiver_pids():
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True,
                           timeout=15, creationflags=_NO_WINDOW)
        _receiver["checked"] = 0.0
        if _receiver_running():
            raise EdrError("the old receiver could not be stopped; close its window and try again",
                           "still-running", 409)
    subprocess.Popen(_bridge("consume"), cwd=config.REPO, creationflags=_NEW_CONSOLE)
    _receiver["running"] = None
    return {"ok": True}


def _settings(action, *args) -> dict:
    try:
        return action(config.REPO / "edr" / "config.yaml", *args)
    except edr_settings.SettingsError as exc:
        raise EdrError(str(exc), "invalid-setting") from exc


def settings() -> dict:
    return _settings(edr_settings.snapshot)


def save_settings(body: dict) -> dict:
    return _settings(edr_settings.write, body)


def result_file(run_id: str, name: str) -> tuple[Path, str]:
    """One file from a run's results folder, never anything outside it."""
    root = _folder(_config()["run"]["evidence_dir"])
    if run_id not in (p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else True:
        raise EdrError("no such analysis", "unknown-run", 404)
    folder = root / run_id / RESULTS
    names = {p.name for p in folder.iterdir() if p.is_file()} if folder.is_dir() else set()
    if name not in names:
        raise EdrError("no such file", "unknown-file", 404)
    return folder / name, mimetypes.guess_type(name)[0] or "application/octet-stream"
