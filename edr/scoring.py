"""Explainable static and dynamic threat-score helpers."""
import re
from pathlib import Path

from .attribution import FileMap, ProcessMap, iter_events, to_int
from .behaviour import matches as command_matches
from .decoys import decoy_of

# Files and tasks Windows itself rewrites in every run, sample or not. Only
# *modified* entries qualify, and never anything that can be executed: a new
# file in one of these folders is still counted.
_NOISE = re.compile(
    r"\\CryptnetUrlCache\\|\\ConnectedDevicesPlatform\\|\\Microsoft\\Windows\\(?:WebCache|Caches|"
    r"Explorer|Notifications|ActionCenterCache|UsrClass)|\\Packages\\Microsoft\.[^\\]+\\|"
    r"\\(?:ntuser|usrclass)\.dat|\\USOShared\\|\\Microsoft\\(?:Diagnosis|Search|Network)\\|"
    r"^task::Microsoft\\Windows\\(?:SoftwareProtectionPlatform|UpdateOrchestrator|WindowsUpdate)\\",
    re.I)
# Caches that only ever hold data Windows fetched for itself. New files here are
# normal too, as long as nothing in them can run (see _is_program).
_CACHE = re.compile(
    r"\\Microsoft\\Cryptnet(?:Url|Flush)Cache\\(?:Content|MetaData)\\[0-9A-F_]+$|"
    r"\\Packages\\Microsoft\.Windows\.ContentDeliveryManager_[^\\]+\\LocalState\\|"
    r"\\Packages\\microsoft\.windowscommunicationsapps_[^\\]+\\|"
    r"^C:\\ProgramData\\USOShared\\Logs\\|"
    r"\\Microsoft\\Windows\\DeviceMetadataCache\\dmrc\.idx$|"
    r"\\Microsoft\\Windows\\Recent\\(?:Custom|Automatic)Destinations\\[0-9a-f]+\.|"
    r"\\Microsoft\\Windows\\wfp\\wfpdiag\.etl$|"
    r"\\regid\.1991-06\.com\.microsoft\\[^\\]+\.swidtag$", re.I)
# The scheduled task this project creates to start the sample (vm_manager.TASK_NAME).
_OWN_TASK = "task::EDR_SAMPLE"
_EXECUTABLE = re.compile(r"\.(?:exe|dll|scr|sys|com|cpl|ps1|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|msi)$",
                         re.I)
_NETWORK_CAP = 50
# Full points for what the sample did, fewer when nobody knows who did it.
_STARTUP, _STARTUP_UNKNOWN, _STARTUP_CAP = 25, 10, 50
_FILE, _FILE_UNKNOWN, _FILE_CAP = 10, 5, 30
_INJECTION, _RANSOM, _RANSOM_NOTE, _BAD_DROP = 40, 60, 20, 40
_PERSONAL = re.compile(r"^\\users\\[^\\]+\\(?:desktop|documents|pictures|music|videos|downloads)\\")
_MANY_FILES = 10
_LAUNCHABLE = (".exe", ".dll", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".lnk", ".scr")
_MAX_LAG = 10         # seconds behind at the end; the guest drains this much on stop


def _is_noise(name, change):
    if _EXECUTABLE.search(name):
        return False
    return bool(_CACHE.search(name)) or (change == "modified" and bool(_NOISE.search(name)))


def _is_program(artifacts, sha256):
    """Whether the collected copy is a program, whatever it is called.

    A file that was not collected counts as one: we cannot rule it out.
    """
    sha256 = str(sha256 or "")
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return True
    for path in artifacts.glob(sha256[:12] + "_*"):
        try:
            with path.open("rb") as stream:
                return stream.read(2) == b"MZ"
        except OSError:
            break
    return True


def _ransomware(files, pids, changed):
    """Signals for mass changes to a user's own files. ``changed`` lists file_dropped paths."""
    touched, notes = set(), {}
    for pid in pids:
        for kind, path in files.by_pid.get(pid, ()):
            if _PERSONAL.search(path) and kind != files.CREATED:
                touched.add(path)
            if kind == files.CREATED and path.endswith((".txt", ".html", ".hta")):
                folder, _, name = path.rpartition("\\")
                notes.setdefault(name, set()).add(folder)
    # Nothing in the sandbox has a reason to change the bait, so here it does
    # not matter whether Windows said who did it.
    every = [path for actions in files.by_pid.values() for _, path in actions]
    bait = {name for name in map(decoy_of, [*changed, *every]) if name}
    signals = []
    if len(bait) >= 3 or len(touched) >= _MANY_FILES:
        evidence = [f"bait file: {name}" for name in sorted(bait)] or sorted(touched)
        signals.append({"rule": "ransomware", "points": _RANSOM,
                        "count": max(len(bait), len(touched)),
                        "description": "Changed, renamed or deleted many of the user's documents, "
                                       "as ransomware does", "evidence": evidence[:10]})
    spread = [name for name, folders in notes.items() if len(folders) >= 3]
    if spread:
        signals.append({"rule": "ransom_note", "points": _RANSOM_NOTE, "count": len(spread),
                        "description": "Wrote the same text file into many folders",
                        "evidence": sorted(spread)[:10]})
    return signals


def score_dynamic_events(events_path, sample_name=None, network=None, dropped=()):
    """Score one run. ``network`` is the report from host.network_report, if any,
    and ``dropped`` the static results of programs the sample left behind."""
    noise = set()
    processes = set()
    etw_count = 0
    persistence = {}
    dropped_files = {}
    matches, elsewhere, changed = {}, set(), []

    def inspect_text(text, pid, image):
        if owned.sample_pids and to_int(pid) not in owned.sample_pids:
            return                      # another program's command says nothing about the sample
        for rule in command_matches(text):
            found = matches.setdefault(rule.name, {
                "rule": rule.name,
                "points": rule.points,
                "description": rule.description,
                "pid": pid,
                "image": image,
                "evidence": [],
            })
            if text[:240] not in found["evidence"] and len(found["evidence"]) < 10:
                found["evidence"].append(text[:240])

    def flatten(value):
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            return " ".join(flatten(item) for item in value.values())
        if isinstance(value, list):
            return " ".join(flatten(item) for item in value)
        return ""

    path = Path(events_path)
    events = list(iter_events(path))
    owned, files = ProcessMap(events, sample_name), FileMap(events)
    own_names = {path.rpartition("\\")[2] for pid in owned.sample_pids
                 for kind, path in files.by_pid.get(pid, ()) if kind != files.DELETED}
    own_names = {name for name in own_names if name.endswith(_LAUNCHABLE)} | {
        str(sample_name).lower()}

    def startup_owner(data):
        """Windows does not say who changed the registry, but the value names the program."""
        if files.owner("", owned.sample_pids) is None:
            return None
        text = f"{data.get('key')} {data.get('new')}".lower()
        return "sample" if any(name in text for name in own_names) else "unknown"

    finished, lag = False, 0.0
    for event in events:
        if event.get("type") == "agent_stopped":
            finished = True
        elif event.get("type") == "heartbeat":
            etw = (event["data"].get("sensors") or {}).get("etw") or {}
            lag = float(etw.get("lag_seconds") or 0)   # the last one counts: did it catch up?
        sensor, kind, data = event.get("sensor"), event.get("type"), event["data"]
        if sensor == "process" and kind in ("process_start", "process_observed"):
            processes.add(data.get("instance_id") or str(data.get("pid")))
            if kind == "process_start":
                cmdline = str(data.get("cmdline") or "")
                inspect_text(cmdline, data.get("pid", event.get("pid")), data.get("name"))
        elif sensor == "etw" and kind == "etw_event":
            etw_count += 1
            if "powershell" in str(data.get("provider", "")).lower():
                text = flatten(data)
                inspect_text(text, event.get("pid"), data.get("provider"))
        elif sensor == "persistence" and kind == "persistence_change":
            key = str(data.get("key") or data.get("path") or "unknown")
            if _is_noise(key, data.get("change")) or (
                    key == _OWN_TASK and data.get("change") == "added"):
                noise.add(key)
                continue
            persistence.setdefault(key, {
                "key": key,
                "change": data.get("change"),
                "by": startup_owner(data),
            })
        elif sensor == "persistence" and kind == "file_dropped":
            key = str(data.get("path") or data.get("sha256") or "unknown")
            changed.append(key)
            if decoy_of(key):
                continue                # has a signal of its own
            if _is_noise(key, data.get("change")) and not (
                    data.get("change") == "created"
                    and _is_program(path.parent / "artifacts", data.get("sha256"))):
                noise.add(key)
                continue
            owner = files.owner(key, owned.sample_pids)
            if owner == "other":
                elsewhere.add(key)
                continue
            dropped_files.setdefault(key, {
                "path": key,
                "change": data.get("change"),
                "sha256": data.get("sha256"),
                "by": owner,
            })

    def worth(items, full, unknown, cap):
        return min(cap, sum(unknown if i["by"] == "unknown" else full for i in items.values()))

    def listed(items):                  # proven ones first
        return [{k: v for k, v in i.items() if v is not None}
                for i in sorted(items.values(), key=lambda i: i["by"] == "unknown")][:10]

    process_points = worth(persistence, _STARTUP, _STARTUP_UNKNOWN, _STARTUP_CAP)
    file_points = worth(dropped_files, _FILE, _FILE_UNKNOWN, _FILE_CAP)
    signals = []
    if persistence:
        signals.append({
            "rule": "persistence_change",
            "points": process_points,
            "count": len(persistence),
            "description": "Persistence locations changed during the run",
            "evidence": listed(persistence),
        })
    if dropped_files:
        signals.append({
            "rule": "file_dropped",
            "points": file_points,
            "count": len(dropped_files),
            "description": "Files were created or modified in watched locations",
            "evidence": listed(dropped_files),
        })
    for match in matches.values():
        signals.append(match)

    extra = _ransomware(files, owned.sample_pids, changed)
    if owned.injected:
        extra.append({
            "rule": "code_injection", "points": _INJECTION, "count": len(owned.injected),
            "description": "Started code inside another program",
            "evidence": [f"{owned.name(source)} ({source}) into {owned.name(target)} ({target})"
                         for target, source in owned.injected.items()][:10]})
    bad = [item for item in dropped if item.get("verdict") == "malicious"]
    if bad:
        extra.append({
            "rule": "dropped_malware", "points": _BAD_DROP, "count": len(bad),
            "description": "Left behind a program that the static model calls malicious",
            "evidence": [f"{i.get('path')}: {i.get('score')}/100" for i in bad][:10]})
    signals += extra

    # Only traffic proven to be the sample's scores; the rest is in the report.
    network_points = 0
    for finding in (network or {}).get("findings", []):
        if finding["of_sample"]:
            network_points += finding["points"]
            signals.append({"rule": "network_" + finding["rule"], "points": finding["points"],
                            "description": finding["description"],
                            "evidence": finding["evidence"]})
    network_points = min(_NETWORK_CAP, network_points)

    telemetry_present = bool(processes or etw_count or persistence or dropped_files)
    if not telemetry_present:
        score, label = None, "unknown"
    else:
        score = min(100, process_points + file_points + network_points +
                    sum(item["points"] for item in [*matches.values(), *extra]))
        label = "high" if score >= 60 else "suspicious" if score >= 25 else "no_indicators_observed"
    warning = None
    # A low score is only worth something if the sensors kept up.
    complete = finished and lag < _MAX_LAG
    if telemetry_present and not complete:
        warning = ("the guest sensors did not keep up, so activity of the sample may be missing "
                   "from this run; do not read a low score as proof that the sample is harmless")
        if label == "no_indicators_observed":
            label = "incomplete"
    if telemetry_present and owned.sample_executed is False:
        warning = (f"{sample_name} was never seen starting in the guest, so this run says nothing "
                   "about the sample; any signals come from other processes")
        score, label = None, "sample_not_executed"

    return {
        "warning": warning,
        "score": score,
        "label": label,
        "scale": "0-100 explainable heuristic; not a calibrated probability",
        "signals": signals,
        "coverage": {
            "process_instances_observed": len(processes),
            "etw_events_observed": etw_count,
            "persistence_changes": len(persistence),
            "dropped_files": len(dropped_files),
            "sample_executed": owned.sample_executed,
            "telemetry_complete": complete,
            "sensor_lag_seconds": round(lag, 1),
            "sample_processes": len(owned.sample_pids),
            "ignored_windows_changes": sorted(noise)[:50],
            "changes_by_other_programs": sorted(elsewhere)[:50],
            "injected_processes": len(owned.injected),
            "packet_capture": bool(((network or {}).get("coverage") or {}).get("packet_capture")),
        },
    }


def build_scores(static_result, dynamic_result):
    from .host.threat import assess         # the guest has no host folder, and no use for this
    scores = {
        "static": static_result or {
            "status": "not_requested",
            "score": None,
            "reason": "static analysis was not requested",
        },
        "dynamic": dynamic_result,
    }
    return {"threat": assess(scores), **scores}
