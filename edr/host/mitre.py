"""ATT&CK techniques of one run, with what MITRE says about finding and stopping them.

The texts come from data/mitre.json, made by edr/tools/build_mitre.py out of
ATT&CK, CAR (ready-made detections) and D3FEND (counter-measures).
"""
import json
import re
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).with_name("data") / "mitre.json"
_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

# What each of our own findings is called in ATT&CK.
RULES = {
    # the sandbox, and command lines (edr/behaviour.py)
    "backup_deletion": "T1490", "security_disabled": "T1562.001", "password_theft": "T1003",
    "log_clearing": "T1070.001", "powershell_encoded": "T1027.010", "script_download": "T1105",
    "remote_script_host": "T1218", "library_from_user_folder": "T1218.011", "account_added": "T1136.001",
    "autostart_command": "T1547.001", "persistence_change": "T1547", "hidden_script": "T1564.003",
    "ransomware": "T1486", "ransom_note": "T1486", "code_injection": "T1055", "dropped_malware": "T1105",
    # the network
    "network_executable_download": "T1105", "network_generated_domain": "T1568.002",
    "network_beaconing": "T1071", "network_unusual_port": "T1571", "network_bulk_upload": "T1041",
    "network_lateral_scan": "T1021", "network_cleartext_post": "T1071.001",
    # the file itself (filetypes.py)
    "not_a_picture": "T1036.008", "embedded_program": "T1027.009", "picture_with_payload": "T1027.003",
    "data_after_shortcut": "T1027.012", "shortcut_to_interpreter": "T1204.002", "borrowed_icon": "T1036",
    "hidden_arguments": "T1027.012", "disguised_member": "T1036.007", "obfuscated": "T1027",
    "hidden_command": "T1027.010", "pdf_script": "T1059.007", "pdf_launch": "T1204.002",
    "macros": "T1059.005", "macro_autostart": "T1204.002", "macro_runs_programs": "T1059.005",
    "remote_template": "T1221", "dde": "T1559.002", "equation": "T1203",
}


@lru_cache(maxsize=1)
def knowledge():
    try:
        return json.loads(DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"tactics": [], "moved": {}, "techniques": {}}


def describe(technique):
    """The entry of one technique under its present number, or None."""
    data = knowledge()
    number = data["moved"].get(technique, technique)
    entry = data["techniques"].get(number)
    if entry is None and "." in number:         # a removed sub-technique: its parent still explains it
        number = data["moved"].get(number.split(".")[0], number.split(".")[0])
        entry = data["techniques"].get(number)
    if entry is None:
        return None
    entry = {**entry, "id": number, "url": "https://attack.mitre.org/techniques/" + number.replace(".", "/")}
    parent = data["techniques"].get(number.split(".")[0]) or {}
    if "." in number:
        entry["parent"] = parent.get("name")
        for part in ("car", "defend"):
            entry[part] = entry[part] or parent.get(part) or []
    elif not entry["car"]:
        entry["car"] = list({c[0]: c for t, e in data["techniques"].items()
                             if t.startswith(number + ".") for c in e["car"]}.values())
    return entry


def collect(static, dynamic) -> list:
    """Every technique with the evidence for it, the best supported first."""
    found = {}

    def add(number, source, why):
        entry = describe(number)
        if entry:
            item = found.setdefault(entry["id"], {**entry, "seen": []})
            if [source, why] not in item["seen"]:
                item["seen"].append([source, why])

    for signal in dynamic.get("signals") or []:
        if signal.get("rule") in RULES:
            add(RULES[signal["rule"]], "Sandbox", str(signal.get("description") or signal["rule"]))
    for finding in (static.get("file_checks") or {}).get("findings") or []:
        if finding.get("rule") in RULES:
            add(RULES[finding["rule"]], "File", str(finding.get("description")))
    capa = (static.get("findings") or {}).get("capa") or {}
    by_ability = {t: c["name"] for c in capa.get("capabilities") or [] for t in c.get("attack") or []}
    for text in capa.get("attack") or []:
        for number in _ID.findall(text)[:1]:
            add(number, "Code", f"capa: {by_ability.get(number, 'a matching ability in the code')}")
    for text in (static.get("emulation") or {}).get("attack") or []:
        for number in _ID.findall(text):
            add(number, "Emulation", "a guess from the Windows functions it called")
    weight = {"Sandbox": 0, "File": 1, "Code": 2, "Emulation": 3}
    return sorted(found.values(), key=lambda t: (min(weight[s] for s, _ in t["seen"]), t["id"]))


def short(techniques) -> list:
    """What other pages need: number, name, tactics and link."""
    return [{"id": t["id"], "name": t["name"], "tactics": t["tactics"], "url": t["url"],
             "sources": sorted({s for s, _ in t["seen"]})} for t in techniques]
