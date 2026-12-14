"""The EDR settings an operator changes, read from and written to edr/config.yaml.

Only the options listed here can be changed. Paths, commands, credentials and
the guest's own sensor settings are left out: the first three decide what this
PC executes, and the last live inside the sandbox snapshot, so editing them
here would look saved and do nothing.

The file stays the operator's: a change replaces one value where it stands and
leaves every comment and every other line alone.
"""

from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path

import yaml

MB = 1024 * 1024
_ADDRESS = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,252}):([0-9]{1,5})")
_lock = threading.Lock()


class SettingsError(Exception):
    """A value this module refuses, with the option it belongs to."""

    def __init__(self, message: str, key: str | None = None) -> None:
        super().__init__(message)
        self.key = key


def _number(key, paths, label, detail, unit, low, high, default, factor=1, receiver=False):
    return {"key": key, "paths": paths, "label": label, "detail": detail, "type": "number",
            "unit": unit, "min": low, "max": high, "default": default, "factor": factor,
            "receiver": receiver}


def _switch(key, path, label, detail, default, warning=None):
    return {"key": key, "paths": [path], "label": label, "detail": detail, "type": "switch",
            "default": default, "warning": warning, "receiver": False}


# "{vm}" is the active sandbox profile.
GROUPS = [
    {"id": "run", "label": "Sandbox run", "detail": "", "options": [
        _number("duration", ["run.duration_seconds"], "Watch time",
                "Can be changed for one run.",
                "seconds", 10, 3600, 120),
        _switch("internet", "run.internet", "Internet access by default",
                "Off: attempts to connect are recorded, but nothing gets out.",
                False, "Malware could reach its operators or attack others from your connection."),
        _switch("elevated", "run.run_elevated", "Run programs as administrator",
                "As if the user accepted the Windows prompt.", False),
        _switch("headless", "vms.{vm}.headless", "Hide the sandbox window",
                "Screenshots and video still work.", False),
        _switch("auto_click", "run.auto_click", "Click through installers",
                "Presses Next, I agree and OK. VirtualBox only.", False),
        _switch("update_guest", "run.update_guest", "Update the sensors before each run",
                "", False),
    ]},
    {"id": "evidence", "label": "Evidence", "detail": "", "options": [
        _switch("screenshots", "collect.host_screenshots", "Screenshots",
                "Before the program starts and at the end. The sensors add one every ten seconds.", True),
        _switch("video", "collect.video", "Video",
                "Films the screen while the program runs. VirtualBox only, about 3 MB a minute.", False),
        _switch("capture", "collect.network_capture", "Network capture",
                "Needed for the network report; also opens in Wireshark.", False),
        _switch("memory_dump", "collect.vm_memory_dump", "Memory dump",
                "For Volatility.", False,
                "Adds 2 to 6 GB to every run."),
    ]},
    {"id": "memory", "label": "Memory", "detail": "When this PC is short of it.", "options": [
        _number("min_memory", ["vms.{vm}.min_memory_mb"], "Least memory for the sandbox",
                "With less, a run does not start.", "MB", 1024, 16384, 2048),
        _number("reserve", ["vms.{vm}.host_reserve_mb"], "Keep free for this PC",
                "", "MB", 256, 8192, 768),
    ]},
    {"id": "static", "label": "Static analysis", "detail": "Without running the file on this PC.", "options": [
        _switch("static", "static_analysis.enabled", "Static analysis",
                "The model's score and the signature.", False),
        _number("static_timeout", ["static_analysis.timeout_seconds"], "Time limit",
                "", "seconds", 60, 7200, 1800),
        _switch("capa", "static_analysis.capa", "Look for capabilities",
                "What the code can do, such as recording keys (capa).", False),
        _number("capa_timeout", ["static_analysis.capa_timeout_seconds"], "Time for capabilities",
                "Large files need many minutes.",
                "seconds", 10, 3600, 180),
        _switch("threat_intel", "static_analysis.threat_intel", "Ask threat intelligence",
                "VirusTotal, MalwareBazaar and others. Only the SHA-256 is sent.", False),
        _number("dropped_files", ["static_analysis.dropped_files"], "Programs left behind",
                "How many are analysed after a sandbox run, about 25 seconds each.", "files", 0, 50, 5),
        _switch("emulation", "static_analysis.emulation", "Emulate programs (Qiling)",
                "Follows the first steps of a program in the Qiling VM. Adds one to three minutes.", False),
        _switch("emulation_start", "static_analysis.emulation_start_vm", "Start the Qiling VM when needed",
                "It is shut down again afterwards. Off: emulates only while the VM is on.", True),
        _number("emulation_seconds", ["static_analysis.emulation_seconds"], "Emulation time",
                "", "seconds", 10, 600, 60),
    ]},
    {"id": "auto", "label": "Automatic",
     "detail": "What happens without you. Your own decisions are never changed.", "options": [
         _switch("auto_static", "auto.static_analysis", "Analyse new files on arrival",
                 "Static analysis, threat intelligence and emulation.", False),
         _switch("auto_sandbox", "auto.sandbox", "Run undecided files in the sandbox",
                 "Without internet, and only while the sandbox is free. A quiet run releases a "
                 "file that is signed or that the model calls benign.", False,
                 "The sandbox is reset before and after each file."),
         _switch("block_malicious", "auto.block_malicious", "Block clear malware",
                 "When threat intelligence knows it as malware, or its behaviour in the sandbox is "
                 "clearly malicious. The model alone is never enough.", False,
                 "Files already waiting are decided too."),
         _switch("release_known", "auto.release_known", "Release known programs",
                 "Files on the CIRCL list of known programs.", False, "Files already waiting are decided too."),
         _switch("release_trusted", "auto.release_trusted", "Release files of trusted publishers",
                 "Unless another check calls the file malicious.", False,
                 "Signing keys get stolen: name only publishers you need."),
         {"key": "trusted_publishers", "paths": ["auto.trusted_publishers"],
          "label": "Trusted publishers", "type": "list", "default": [], "receiver": False,
          "detail": "One per line, exactly as shown under Publisher."},
     ]},
    {"id": "endpoints", "label": "Files and verdicts", "detail": "",
     "options": [
         # One limit in two places: a file the receiver accepts must also be analysable.
         _number("max_size", ["intake.max_sample_bytes", "static_analysis.max_bytes"],
                 "Largest file accepted", "",
                 "MB", 1, 2048, 100, factor=MB, receiver=True),
         {"key": "broker", "paths": ["intake.kafka.bootstrap_servers"], "label": "Kafka address",
          "detail": "Must be the address in every agent's agent.json.", "type": "text",
          "default": "127.0.0.1:9092", "receiver": True},
         _switch("verdicts", "verdicts.enabled", "Send verdicts to the agents",
                 "Needed to block and release files.", False),
         _switch("commands", "commands.enabled", "Send commands to the agents",
                 "End a program, or isolate a PC.", False),
     ]},
    {"id": "limits", "label": "Waiting times", "detail": "Raise these if runs fail on a slow PC.",
     "options": [
         _number("boot", ["vms.{vm}.boot_timeout"], "Sandbox start",
                 "", "seconds", 30, 1800, 240),
         _number("agent", ["run.agent_timeout"], "Sensors connect",
                 "", "seconds", 30, 1800, 120),
         _number("sensors", ["run.sensors_timeout"], "Clean state recorded",
                 "", "seconds", 30, 1800, 300),
         _number("collect", ["run.agent_stop_timeout"], "Results collected",
                 "", "seconds", 30, 1800, 240),
     ]},
]
OPTIONS = {option["key"]: option for group in GROUPS for option in group["options"]}


def _read(path: Path) -> tuple[str, dict]:
    try:
        with open(path, encoding="utf-8", newline="") as stream:
            text = stream.read()
        data = yaml.safe_load(text)
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise SettingsError(f"{path.name} cannot be read: {exc}") from exc
    if not isinstance(data, dict):
        raise SettingsError(f"{path.name} is not a settings file")
    return text, data


def _paths(option: dict, data: dict) -> list[list[str]]:
    # The profile name may contain dots, so it is put in after splitting.
    vm = str(data.get("active_vm"))
    return [[vm if part == "{vm}" else part for part in path.split(".")] for path in option["paths"]]


def _lookup(data, path: list[str], default):
    for part in path:
        if not isinstance(data, dict) or part not in data:
            return default
        data = data[part]
    return data


def snapshot(path: Path) -> dict:
    _, data = _read(path)
    profile = _lookup(data, ["vms", str(data.get("active_vm"))], {}) or {}
    groups = []
    for group in GROUPS:
        options = []
        for option in group["options"]:
            factor = option.get("factor", 1)
            value = _lookup(data, _paths(option, data)[0], None)
            if value is None:
                value = option["default"]
            elif factor != 1 and isinstance(value, (int, float)):
                value = round(value / factor)
            options.append({**{k: v for k, v in option.items() if k not in ("paths", "factor")},
                            "value": value})
        groups.append({**group, "options": options})
    return {"groups": groups, "file": "edr/config.yaml", "sandbox": {
        "name": profile.get("name") or profile.get("vmx_path"),
        "snapshot": profile.get("clean_snapshot"), "address": profile.get("ssh_host"),
        "user": profile.get("guest_user")}}


def _check(option: dict, value):
    key, kind = option["key"], option["type"]
    if kind == "switch":
        if not isinstance(value, bool):
            raise SettingsError(f"{option['label']} must be on or off", key)
        return value
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, int) \
                or not option["min"] <= value <= option["max"]:
            raise SettingsError(f"{option['label']} must be a whole number from {option['min']} "
                                f"to {option['max']} {option['unit']}", key)
        return value * option["factor"]
    if kind == "list":
        if not isinstance(value, list) or len(value) > 100 or not all(
                isinstance(v, str) and 0 < len(v.strip()) <= 200 and v.isprintable() for v in value):
            raise SettingsError(f"{option['label']} must be at most 100 names", key)
        return list({v.strip().casefold(): v.strip() for v in value}.values())
    match = _ADDRESS.fullmatch(value) if isinstance(value, str) else None
    if not match or not 1 <= int(match.group(2)) <= 65535:
        raise SettingsError(f"{option['label']} must look like 192.168.56.1:9092", key)
    return value


def _replace(text: str, path: list[str], value) -> str:
    """Put one value in its place, found by the YAML parser rather than by pattern."""
    shown = ("true" if value is True else "false" if value is False
             else json.dumps(value, ensure_ascii=False) if isinstance(value, list) else str(value))
    node = yaml.compose(text, Loader=yaml.SafeLoader)
    for depth, part in enumerate(path):
        if not isinstance(node, yaml.MappingNode) or node.flow_style:
            raise SettingsError(f"{'.'.join(path[:depth])} is not a section in the file")
        found = next((v for k, v in node.value if k.value == part), None)
        if found is None:
            if depth != len(path) - 1:
                raise SettingsError(f"{'.'.join(path[:depth + 1])} is missing from the file")
            first = node.value[0][0].start_mark
            newline = "\r\n" if "\r\n" in text else "\n"
            return (text[:first.index] + f"{part}: {shown}{newline}" + " " * first.column
                    + text[first.index:])
        node = found
    if not isinstance(node, yaml.SequenceNode if isinstance(value, list) else yaml.ScalarNode):
        raise SettingsError(f"{'.'.join(path)} has an unexpected form in the file")
    start, end = node.start_mark.index, node.end_mark.index
    if isinstance(value, list) and not node.flow_style:
        end = node.value[-1].end_mark.index     # the list itself ends after the next comment
    rest = text[end:]
    gap = re.match(r" {2,}(?=#)", rest)
    if gap:                                     # keep the comment in its column
        rest = " " * max(2, len(gap.group()) + (end - start) - len(shown)) + rest[gap.end():]
    return text[:start] + shown + rest


def write(path: Path, patch: object) -> dict:
    """Save the given options. All of them are valid, or none is written."""
    if not isinstance(patch, dict) or not patch:
        raise SettingsError("there is nothing to save")
    unknown = sorted(str(k) for k in set(patch) - set(OPTIONS))
    if unknown:
        raise SettingsError(f"unknown setting: {', '.join(unknown)}")
    checked = {key: _check(OPTIONS[key], value) for key, value in patch.items()}
    with _lock:
        text, data = _read(path)
        wanted = []
        for key, value in checked.items():
            for target in _paths(OPTIONS[key], data):
                text = _replace(text, target, value)
                wanted.append((target, value))
        result = yaml.safe_load(text)
        if any(_lookup(result, target, None) != value for target, value in wanted):
            raise SettingsError("the change could not be written safely; edit the file by hand")
        temp = path.with_name(path.name + ".tmp")
        with open(temp, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        os.replace(temp, path)
    return {**snapshot(path),
            "restart_receiver": any(OPTIONS[key]["receiver"] for key in patch)}
