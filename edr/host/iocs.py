"""Indicators of one run, as a list another tool can read: results/iocs.csv and iocs.json.

An indicator says where else to look, not that something is bad: a malicious
program may also ask an honest site whether it is online.
"""
import csv
import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from ..attribution import FileMap, iter_events

ORDER = ("SHA-256", "SHA-1", "MD5", "IP", "Domain", "URL", "File", "Registry key", "Scheduled task", "Mutex")
PER_TYPE = 100


def _public(value):
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _names(network):
    """Names the sample looked up, without what Windows adds: reverse lookups and the lab's own suffix."""
    asked = {str(q.get("name") or "").lower().strip("."): q for q in network.get("dns") or [] if q.get("of_sample")}
    for name, query in asked.items():
        if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", name) or name.endswith((".arpa", ".local", ".lan")):
            continue
        if any(other != name and name.startswith(other + ".") for other in asked):
            continue
        yield name, ", ".join(query.get("answers") or []) or "no answer"


def collect(run_dir, run, network=None) -> list:
    scores = run.get("scores") or {}
    static, sample = scores.get("static") or {}, run.get("sample") or {}
    checks, emulation = static.get("file_checks") or {}, static.get("emulation") or {}
    inside = (static.get("findings") or {}).get("network") or {}
    network = network or {}
    found = {}

    def add(kind, value, source, detail=""):
        value = re.sub(r"[\x00-\x1f]", "", str(value or "")).strip()[:500]
        if value:
            item = found.setdefault((kind, value.lower()), {
                "type": kind, "value": value, "sources": [], "detail": str(detail or "")[:300]})
            if source not in item["sources"]:
                item["sources"].append(source)

    name = (run.get("intake") or {}).get("file_name") or sample.get("guest_name") or sample.get("name")
    for key, kind in (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5")):
        add(kind, sample.get(key), "The file", name)
    for flow in network.get("connections") or []:
        # Port 53 is the sandbox's own name server.
        if flow.get("of_sample") and flow.get("remote_port") != 53 and _public(flow.get("remote")):
            add("IP", flow["remote"], "Contacted", f"{flow.get('host') or 'no name'}, port {flow.get('remote_port')}, "
                                                   f"by {flow.get('process') or 'an unknown program'}")
            http = flow.get("http") or {}
            if isinstance(http, dict) and http.get("path") and (http.get("host") or flow.get("host")):
                add("URL", f"http://{http.get('host') or flow['host']}{http['path']}", "Contacted")
    for domain, answer in _names(network):
        add("Domain", domain, "Looked up", answer)
    for source, kinds in (
            ("In the file", (("URL", inside.get("urls")), ("Domain", inside.get("domains")), ("IP", inside.get("ips")),
                             ("URL", checks.get("addresses")))),
            ("In its memory", (("URL", emulation.get("addresses")), ("Mutex", emulation.get("mutexes"))))):
        for kind, values in kinds:
            for value in values or []:
                add(kind, value, source)
                host = urlsplit(value).hostname if kind == "URL" and "://" in str(value) else None
                if host:
                    add("IP" if _public(host) else "Domain", host, source)
    for item in checks.get("programs") or []:
        add("SHA-256", item.get("sha256"), "Inside the file", item.get("name"))

    if run.get("detonation_approved"):
        pids = set(network.get("sample_pids") or [])
        events = list(iter_events(Path(run_dir) / "events.jsonl")) if pids else []
        files = FileMap(events)
        for event in events:
            data = event.get("data") or {}
            if event.get("type") == "file_dropped" and files.owner(data.get("path"), pids) == "sample":
                add("File", data.get("path"), "Written", data.get("change"))
                if data.get("change") == "added":
                    add("SHA-256", data.get("sha256"), "Written", data.get("path"))
        for item in run.get("dropped_files") or []:
            add("SHA-256", item.get("sha256"), "Written", item.get("path"))
        for signal in (scores.get("dynamic") or {}).get("signals") or []:
            for evidence in signal.get("evidence") or [] if signal.get("rule") == "persistence_change" else []:
                key = str(evidence.get("key") if isinstance(evidence, dict) else evidence)
                task = key.startswith("task::")
                add("Scheduled task" if task else "Registry key", key.removeprefix("task::"), "Changed",
                    evidence.get("change") if isinstance(evidence, dict) else "")

    listed, count = [], {}
    for item in sorted(found.values(), key=lambda i: ORDER.index(i["type"])):
        count[item["type"]] = count.get(item["type"], 0) + 1
        if count[item["type"]] <= PER_TYPE:
            listed.append({**item, "source": ", ".join(item.pop("sources"))})
    return listed


def _cell(value):
    # A spreadsheet would run a cell that starts like a formula, and these values come from malware.
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


def write(results, items):
    (Path(results) / "iocs.json").write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")
    with open(Path(results) / "iocs.csv", "w", newline="", encoding="utf-8-sig") as stream:
        rows = csv.writer(stream)
        rows.writerow(["type", "value", "source", "detail"])
        rows.writerows([_cell(str(i[k])) for k in ("type", "value", "source", "detail")] for i in items)
