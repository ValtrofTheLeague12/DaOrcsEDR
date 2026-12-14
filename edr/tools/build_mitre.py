"""Build edr/host/data/mitre.json: what the report says about each ATT&CK technique.

    python edr/tools/build_mitre.py [--fetch]

Sources, all on this PC: the ATT&CK bundle (cti-cache/knowledge), a checkout of
MITRE CAR (mittre_car) and the D3FEND cache of python/d3fend_map.py. ``--fetch``
first asks d3fend.mitre.org about techniques that the cache does not have yet;
only technique numbers are sent. Run it again when one of them is updated.
"""
import argparse
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "edr" / "host" / "data" / "mitre.json"


def plain(text, sentences):
    text = re.sub(r"\(Citation:[^)]*\)", "", str(text or ""))
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>|`", "", text).split("\n\n")[0]
    text = re.sub(r"\s+", " ", text).strip()
    return " ".join(re.split(r"(?<=[.!?]) (?=[A-Z])", text)[:sentences])[:420]


def number(item):
    return next((r["external_id"] for r in item.get("external_references") or []
                 if r.get("source_name") == "mitre-attack"), None)


def attack(path):
    everything = json.loads(path.read_text(encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in everything}
    gone = {o["id"] for o in everything if o.get("revoked") or o.get("x_mitre_deprecated")}
    tactics = {o["x_mitre_shortname"]: o["name"] for o in everything if o["type"] == "x-mitre-tactic"}
    matrix = next(o for o in everything if o["type"] == "x-mitre-matrix")
    order = [by_id[ref]["name"] for ref in matrix["tactic_refs"]]
    found, moved = {}, {}
    for item in everything:
        if item["type"] != "attack-pattern" or item["id"] in gone \
                or "Windows" not in (item.get("x_mitre_platforms") or []):
            continue
        found[number(item)] = {
            "name": item["name"], "about": plain(item.get("description"), 2),
            "tactics": [tactics[p["phase_name"]] for p in item.get("kill_chain_phases") or []
                        if p["phase_name"] in tactics],
            "detect": [], "mitigate": [], "car": [], "defend": []}
    for link in everything:
        if link["type"] != "relationship" or link["id"] in gone:
            continue
        source, target = by_id.get(link["source_ref"]), by_id.get(link["target_ref"])
        if not source or not target or target["type"] != "attack-pattern":
            continue
        if link["relationship_type"] == "revoked-by":
            moved[number(source)] = number(target)
            continue
        entry = found.get(number(target))
        if entry is None or source["id"] in gone:
            continue
        if link["relationship_type"] == "mitigates":
            advice = plain(link.get("description"), 1)
            if re.search(r"ptrace|/proc/|Linux|macOS|SELinux", advice) and "Windows" not in advice:
                advice = ""                     # it is about another system
            entry["mitigate"].append([number(source), source["name"], advice])
        elif link["relationship_type"] == "detects":
            for ref in source.get("x_mitre_analytic_refs") or []:
                analytic = by_id.get(ref) or {}
                if "Windows" in (analytic.get("x_mitre_platforms") or []):
                    logs = [f"{s.get('name')} {s.get('channel') or ''}".strip()[:80]
                            for s in analytic.get("x_mitre_log_source_references") or []]
                    entry["detect"].append([number(source), plain(analytic.get("description"), 2),
                                            list(dict.fromkeys(logs))[:4]])
    return order, found, {old: new for old, new in moved.items() if old and new}


def car(folder, techniques):
    for path in sorted(folder.glob("CAR-*.yaml")):
        item = yaml.safe_load(path.read_text(encoding="utf-8"))
        for covered in item.get("coverage") or []:
            # A sub-technique is named where the analytic is about that one only.
            for technique in covered.get("subtechniques") or [covered.get("technique")]:
                if technique in techniques:
                    techniques[technique]["car"].append([item["id"], item["title"], covered.get("coverage") or ""])


def wanted():
    """Techniques that capa or our own rules can report."""
    sys.path.insert(0, str(ROOT))
    from edr.host.mitre import RULES
    names = {t for t in RULES.values()}
    for path in (ROOT / "capa-rules").rglob("*.yml"):
        names.update(re.findall(r"\[(T\d{4}(?:\.\d{3})?)\]", path.read_text(encoding="utf-8", errors="replace")))
    script = (ROOT / "qiling_dlls" / "_qiling_script.py").read_text(encoding="utf-8")
    names.update(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", script))
    return names


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    order, techniques, moved = attack(ROOT / "cti-cache" / "knowledge" / "enterprise-attack.json")
    car(ROOT / "mittre_car" / "analytics", techniques)
    sys.path.insert(0, str(ROOT / "python"))
    import d3fend_map
    asked = wanted() | {moved[t] for t in wanted() if t in moved}
    answers, meta = d3fend_map.resolve(sorted(asked), offline=not args.fetch)
    print("D3FEND:", meta)
    for technique, rows in answers.items():
        if moved.get(technique) and not techniques.get(moved[technique], {"defend": 1})["defend"]:
            technique = moved[technique]        # D3FEND still uses the old number
        if technique in techniques:
            best = {}
            for row in rows:
                best.setdefault(row["id"], [row["id"], row["name"], row["cat"], row["art"]])
            techniques[technique]["defend"] = list(best.values())[:12]
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps({"tactics": order, "moved": moved, "techniques": dict(sorted(techniques.items()))},
                              ensure_ascii=False, separators=(",", ":")).replace('},"T', '},\n"T') + "\n",
                   encoding="utf-8", newline="\n")
    print(f"{len(techniques)} techniques, {sum(bool(t['car']) for t in techniques.values())} with CAR, "
          f"{sum(bool(t['defend']) for t in techniques.values())} with D3FEND, {OUT.stat().st_size // 1024} KB")
    print("unknown:", sorted(t for t in asked if t not in techniques and t not in moved))


if __name__ == "__main__":
    main()
