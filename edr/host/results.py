"""Evidence folder names, and the one-page report that opens a run.

    evidence/<program>_dynamic/          _2, _3 ... when the program is run again
      results/report.html                start here
      results/network_report.html, process_tree.html, recording.webm, screen_*.jpg, network_nic*.pcap
      run.json, events.jsonl, artifacts/, static/ ...     raw evidence

``<program>_static`` is a run whose detonation was not approved.
"""
import datetime
import html
import json
import re
from pathlib import Path

from ..attribution import iter_events
from . import iocs, mitre
from .threat import assess as threat_assess

RESULTS = "results"
REPORT = "report.html"


def create_run_dir(evidence_root, file_name, dynamic) -> Path:
    """Make a new folder named after the program. Never reuses an existing one."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(str(file_name)).stem).strip("._-")
    # Short, because the static artifacts below it already have long names.
    base = f"{stem[:40].rstrip('._-') or 'sample'}_{'dynamic' if dynamic else 'static'}"
    number = 1
    while True:
        path = Path(evidence_root) / (base if number == 1 else f"{base}_{number}")
        try:
            path.mkdir(parents=True)
        except FileExistsError:
            number += 1
            continue
        (path / RESULTS).mkdir()
        return path


def _e(value):
    return html.escape(str(value), quote=True)


def _evidence(item):
    if not isinstance(item, dict):
        return str(item)
    main = item.get("path") or item.get("key")
    if main:
        return f"{main} ({item['change']})" if item.get("change") else str(main)
    return ", ".join(f"{key}: {value}" for key, value in item.items())


def _table(head, rows, empty):
    if not rows:
        return f"<p class='muted'>{_e(empty)}</p>"
    body = "".join("<tr>" + "".join(f"<td>{_e(cell)}</td>" for cell in row) + "</tr>"
                   for row in rows)
    return ("<div class='scroll'><table><tr>" + "".join(f"<th>{_e(cell)}</th>" for cell in head)
            + f"</tr>{body}</table></div>")


def _threat_intel(found):
    if not found:
        return None
    if found.get("status") != "complete":
        return _section("intel", "Threat intelligence", f"<p class='muted'>Not checked: {_e(found.get('error'))}</p>")
    return _section(
        "intel", "Threat intelligence",
        _facts([("Names given to it", ", ".join(found["families"]))]) if found.get("families") else "",
        _table(("Service", "Opinion", "Answer"),
               [(a["service"], a["verdict"], a["summary"]) for a in found.get("answers") or []]
               + [(name, "unknown", "no record of this file") for name in found.get("no_record") or []],
               "No service knows this file."),
        note="A file nobody knows is not a safe file. Only its SHA-256 was sent.")


def _static_findings(static):
    """What the rules and capa say about the code. Evidence only: no points."""
    found = static.get("findings") or {}
    if not found:
        return None
    capa, yara, network = (found.get(k) or {} for k in ("capa", "yara", "network"))
    tables = []
    for title, head, rows in (
            ("What the code can do", ("Ability", "Area"),
             [(c["name"], c["area"]) for c in capa.get("capabilities") or []]),
            ("Rules that match (YARA)", ("Rule", "About"),
             [(m["name"], m.get("tags") or "") for m in yara.get("matches") or []]),
            ("Windows functions it uses", ("Purpose", "Functions"),
             [(a["kind"], ", ".join(a["functions"])) for a in found.get("apis") or []]),
            ("Addresses in the file", ("Address",),
             [(value,) for kind in ("urls", "domains", "ips") for value in network.get(kind) or []])):
        if rows:
            tables.append(f"<h3>{_e(title)}</h3>" + _table(head, rows, ""))
    notes = []
    if static.get("score") is None and static.get("reason"):
        notes.append(f"No model score: {static['reason']}.")
    if capa.get("packed"):
        notes.append("The file is packed, so most of its code could not be read.")
    if capa.get("error"):
        notes.append(f"Its abilities were not checked: {capa['error']}.")
    return _section("code", "Code", *[f"<p>{_e(note)}</p>" for note in notes],
                    *(tables or ["<p class='muted'>Nothing notable was found.</p>"]),
                    note="Read without running the file. Honest programs match many of these too.")


def _section(anchor, title, *parts, note=None, count=None):
    body = "".join(p for p in parts if p)
    if not body:
        return None
    badge = "" if count is None else f"<span class='count'>{count}</span>"
    return anchor, title, (f"<section id='{anchor}'><h2>{_e(title)}{badge}</h2>"
                           + (f"<p class='muted'>{_e(note)}</p>" if note else "") + body + "</section>")


def _clock(seconds):
    if seconds is None:
        return "end"
    sign, seconds = ("-" if seconds < 0 else ""), abs(int(seconds))
    return f"{sign}{seconds // 60}:{seconds % 60:02d}"


def _size(value):
    if not isinstance(value, (int, float)):
        return "unknown"
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024


def _scale(score):
    mark = "" if score is None else f"<i style='left:{min(99, max(1, score))}%'></i>"
    return (f"<div class='scale' role='img' aria-label='Threat level {_e('unknown' if score is None else score)}"
            f" of 100'>{mark}</div><div class='ticks'><span>0</span><span style='left:40%'>40 suspicious</span>"
            "<span style='left:75%'>75 malicious</span></div>")


def _tone(score):
    return "none" if score is None else "high" if score >= 75 else "medium" if score >= 40 else "low"


def _verdict(threat, name):
    score = threat.get("score")
    parts = "".join(
        f"<li><b>{_e(p['source'])}</b><span class='bar {_tone(p['points'])}'>"
        f"<i style='width:{p['points']}%'></i></span><span class='num'>{p['points']}</span>"
        f"<span>{_e(p['text'])}</span></li>" for p in threat.get("parts") or [])
    against = "".join(f"<li>{_e(a)}</li>" for a in threat.get("against") or [])
    missing = "".join(f"<li>{_e(a)}</li>" for a in threat.get("missing") or [])
    return (f"<section class='verdict {threat['level']}' id='summary'><div class='head'>"
            f"<p class='big'>{'–' if score is None else score}<small>/100</small></p>"
            f"<div><p class='level'>{_e(threat['label'])}</p><h1>{_e(name)}</h1></div></div>{_scale(score)}"
            + (f"<ul class='parts'>{parts}</ul>" if parts else "")
            + "<div class='two'>"
            + (f"<div><h3>In its favour</h3><ul>{against}</ul></div>" if against else "")
            + (f"<div><h3>Not checked</h3><ul>{missing}</ul></div>" if missing else "") + "</div></section>")


def _facts(rows):
    return "<dl class='facts'>" + "".join(
        f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in rows if v not in (None, "")) + "</dl>"


def _load(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _seconds(text, start):
    try:
        return (datetime.datetime.fromisoformat(text) - datetime.datetime.fromisoformat(start)).total_seconds()
    except (TypeError, ValueError):
        return None


def _processes(results, network, start):
    """The sample's own programs, and the same as a tree."""
    mine = set((network or {}).get("sample_pids") or [])
    # The sandbox starts the sample through a scheduled task; that command is ours.
    found = [p for p in _load(results / "process_tree.json").get("processes") or []
             if p.get("pid") in mine and "/TN EDR_SAMPLE" not in str(p.get("cmdline"))]
    ids = {p["instance_id"] for p in found}

    def node(process, seen):
        seen = seen | {process["instance_id"]}
        below = [p for p in found if p.get("parent_instance_id") == process["instance_id"]
                 and p["instance_id"] not in seen]
        command = str(process.get("cmdline") or process.get("exe") or "")[:600]
        when = _seconds(process.get("started_at"), start)
        return (f"<li><b>{_e(process.get('name'))}</b> <span class='muted'>PID {_e(process.get('pid'))}"
                + ("" if when is None else f" · {_clock(when)}") + f"</span><code>{_e(command)}</code>"
                + (f"<ul>{''.join(node(p, seen) for p in below)}</ul>" if below else "") + "</li>")
    roots = [p for p in found if p.get("parent_instance_id") not in ids
             or p.get("parent_instance_id") == p["instance_id"]]
    return found, "<ul class='tree'>" + "".join(node(p, set()) for p in roots) + "</ul>" if roots else ""


def _moments(run_dir, processes, start):
    """What happened when, counted from the start of the program."""
    names = {p["instance_id"]: p["name"] for p in processes}
    rows = [(_seconds(p.get("started_at"), start), "Program started",
             str(p.get("cmdline") or p.get("exe") or p.get("name"))[:300]) for p in processes]
    for event in iter_events(Path(run_dir) / "events.jsonl"):
        if event.get("type") == "process_exit" and event["data"].get("instance_id") in names:
            rows.append((_seconds(event.get("ts_utc"), start), "Program ended",
                         names[event["data"]["instance_id"]]))
    return [(_clock(t), what, detail) for t, what, detail in
            sorted((r for r in rows if r[0] is not None), key=lambda r: r[0])[:60]]


def _fold(title, body):
    return f"<details><summary>{_e(title)}</summary>{body}</details>"


def _emulation(found):
    if not found:
        return None
    if found.get("status") != "complete":
        return _section("emulation", "Emulation", f"<p class='muted'>Not done: {_e(found.get('error'))}</p>")
    return _section(
        "emulation", "Emulation",
        _facts([("Windows calls seen", found.get("calls")), ("How it ended", found.get("end")),
                ("Time", f"{found.get('seconds')} s"), ("Programs unpacked in memory", found.get("memory_images"))]),
        _table(("Function", "Calls"), [(f["name"], f["count"]) for f in found["functions"]], "")
        if found.get("functions") else "",
        _table(("Address in its memory",), [(a,) for a in found["addresses"]], "")
        if found.get("addresses") else "",
        _fold("Step by step", _table(("Second", "Kind", "What"), found["timeline"], ""))
        if found.get("timeline") else "",
        note=None if found.get("finished") else "The emulator could not follow the program to its end, so this "
                                                "shows only its beginning.")


def _file_checks(found):
    if not found:
        return None
    label = found["label"] if found["label"].isupper() else found["label"].lower()
    programs = [(p["name"], "no score" if p.get("score") is None else f"{p['score']}/100, {p.get('verdict')}",
                 (p.get("threat_intel") or {}).get("verdict") or "not asked",
                 (p.get("signature") or {}).get("signer") or "nobody") for p in found.get("programs") or []]
    inside = [(c["name"], "" if c["size"] is None else _size(c["size"]), c["type"] or "", c["sha256"] or "")
              for c in (found.get("contents") or [])[:500]]
    return _section(
        "contents", f"What the {label} contains",
        _table(("Finding", "Points", "Evidence"),
               [(f["description"], f["points"], f.get("evidence") or "") for f in found.get("findings") or []],
               "Nothing suspicious was found."),
        _facts(found.get("details") or []),
        "<h3>Programs inside</h3>" + _table(("Program", "Model", "Threat intelligence", "Signed by"), programs, "")
        if programs else "",
        _fold(f"Files inside ({len(found['contents'])})", _table(("File", "Size", "Kind", "SHA-256"), inside, ""))
        if inside else "",
        _table(("Address inside",), [(a,) for a in found["addresses"]], "") if found.get("addresses") else "",
        _fold("Beginning of the text", f"<pre>{_e(found['excerpt'])}</pre>") if found.get("excerpt") else "")


def _behaviour(run, dynamic, signals, tree):
    rows = [(s.get("description") or s.get("rule"), s.get("points", ""),
             "\n".join(_evidence(i) for i in (s.get("evidence") or [])[:10])) for s in signals]
    dropped = [(d.get("path"), f"{d.get('verdict') or d.get('status')}"
                + ("" if d.get("score") is None else f", {d['score']}/100"),
                (d.get("signature") or {}).get("signer") or "nobody") for d in run.get("dropped_files") or []]
    left = "<h3>Programs it left behind</h3>" + _table(("File", "Static analysis", "Signed by"), dropped, "") \
        if dropped else ""
    if not run.get("detonation_approved"):
        return _section("behaviour", "Behaviour", left)
    if dynamic.get("score") is None:
        why = dynamic.get("reason") or dynamic.get("warning") or dynamic.get("error") or "unknown reason"
        first = f"<p>The sandbox run gave no result: {_e(why)}.</p>"
    else:
        first = _table(("Behaviour", "Points", "Evidence"), rows, "It did nothing suspicious.")
    return _section(
        "behaviour", "Behaviour in the sandbox", first,
        "<h3>Programs it started</h3>" + tree if tree else "", left, count=len(rows) or None,
        note=None if run.get("internet") else "There was no internet access, so downloads and call-backs "
                                              "could not succeed.")


def _network(results, network):
    if not network:
        return None
    totals, hosts = network["totals"], {}
    for flow in network["connections"]:
        if flow["of_sample"]:
            key = (flow["host"] or flow["remote"], flow["remote_port"], flow["proto"].upper(),
                   flow["process"] or "unknown")
            hosts[key] = hosts.get(key, 0) + 1
    lookups = [(q["name"], ", ".join(q.get("answers") or []) or "no answer")
               for q in network.get("dns") or [] if q.get("of_sample")]
    link = " <a href='network_report.html'>All connections</a>" if (results / "network_report.html").is_file() else ""
    return _section(
        "network", "Network",
        _table(("Host", "Port", "Protocol", "Program", "Connections"),
               [(*key, count) for key, count in sorted(hosts.items(), key=lambda i: -i[1])[:50]],
               "It made no connection."),
        "<h3>Names it looked up</h3>" + _table(("Name", "Answer"), lookups[:50], "") if lookups else "",
        f"<p class='muted'>{totals['connections'] - totals['sample_connections']} other connections were recorded, "
        f"{totals['unattributed_connections']} of them without a known program.{link}</p>")


def _screen(results, screens):
    video = ("<video controls preload='metadata' src='recording.webm'></video>"
             if (results / "recording.webm").is_file() else "")
    shots = "".join(
        f"<figure><a href='{_e(s['file'])}'><img src='{_e(s['file'])}' alt='Screen'></a>"
        f"<figcaption>{_e(s.get('title') or _clock(s.get('seconds')))}</figcaption></figure>" for s in screens)
    return _section("screen", "Screen", video, f"<div class='shots'>{shots}</div>" if shots else "")


def _iocs(results, items):
    if not items:
        return None
    links = " ".join(f"<a href='{name}'>{_e(text)}</a>" for name, text in (
        ("iocs.csv", "Download as CSV"), ("iocs.json", "JSON")) if (results / name).is_file())
    groups = {}
    for item in items:
        groups.setdefault(item["type"], []).append((item["value"], item["source"], item["detail"]))
    tables = "".join(
        f"<h3>{_e(kind)}<span class='count'>{len(rows)}</span></h3><div class='values'>"
        + _table(("Value", "Where", "Detail"), rows, "") + "</div>" for kind, rows in groups.items())
    return _section("iocs", "Indicators (IOC)", f"<p class='downloads'>{links}</p>" if links else "", tables,
                    count=len(items), note="Where else to look for this program. An address in the list is not "
                                           "bad by itself: programs also use honest sites.")


SEEN = {"Sandbox": "high", "File": "medium", "Code": "low", "Emulation": "none"}


def _matrix(techniques):
    columns = []
    for tactic in mitre.knowledge()["tactics"]:
        hits = [t for t in techniques if tactic in t["tactics"]]
        if hits:
            columns.append(f"<div><h4>{_e(tactic)}</h4>" + "".join(
                f"<a class='cell {SEEN[t['seen'][0][0]]}' href='#{_e(t['id'])}'><b>{_e(t['id'])}</b>"
                f"{_e(t['name'])}</a>" for t in hits) + "</div>")
    return f"<div class='scroll'><div class='matrix'>{''.join(columns)}</div></div>"


def _out(url, text):
    return f"<a href='{_e(url)}' target='_blank' rel='noopener noreferrer'>{_e(text)}</a>"


def _technique(item):
    title = f"{item['parent']}: {item['name']}" if item.get("parent") else item["name"]
    parts = ["<h4>Why it is listed</h4><ul>" + "".join(
        f"<li>{_e(why)} <span class='muted'>({_e(source.lower())})</span></li>" for source, why in item["seen"][:8])
        + "</ul>"]
    if item["detect"]:
        parts.append("<h4>How to detect it</h4><ul>" + "".join(
            f"<li>{_out('https://attack.mitre.org/detectionstrategies/' + number, number)} {_e(text)}"
            + (f"<br><span class='muted'>Logs: {_e('; '.join(logs))}</span>" if logs else "") + "</li>"
            for number, text, logs in item["detect"][:3]) + "</ul>")
    if item["car"]:
        parts.append("<h4>Ready-made detections (CAR)</h4><ul>" + "".join(
            f"<li>{_out('https://car.mitre.org/analytics/' + number + '/', number)} {_e(name)}"
            + (f" <span class='muted'>({_e(cover.lower())} coverage)</span>" if cover else "") + "</li>"
            for number, name, cover in item["car"][:8]) + "</ul>")
    if item["mitigate"]:
        parts.append("<h4>How to prevent it</h4><ul>" + "".join(
            f"<li>{_out('https://attack.mitre.org/mitigations/' + number, number)} <b>{_e(name)}{'.' if text else ''}</b> {_e(text)}</li>"
            for number, name, text in item["mitigate"][:5]) + "</ul>")
    if item["defend"]:
        groups = {}
        for number, name, group, _artifact in item["defend"]:
            groups.setdefault(group or "Other", []).append(
                _out("https://d3fend.mitre.org/technique/d3f:" + re.sub(r"[^A-Za-z0-9]", "", name) + "/", name))
        parts.append("<h4>Counter-measures (D3FEND)</h4><ul>" + "".join(
            f"<li><b>{_e(group)}:</b> {', '.join(names)}</li>" for group, names in groups.items()) + "</ul>")
    tactics = ", ".join(item["tactics"])
    return (f"<details class='technique {SEEN[item['seen'][0][0]]}' id='{_e(item['id'])}'><summary>"
            f"<b>{_e(item['id'])}</b> {_e(title)} <span class='muted'>{_e(tactics)}</span></summary>"
            f"<p>{_e(item['about'])} {_out(item['url'], 'ATT&CK page')}</p>{''.join(parts)}</details>")


def _attack(techniques):
    if not techniques:
        return None
    legend = "".join(f"<span><i class='{SEEN[source]}'></i>{_e(text)}</span>" for source, text in (
        ("Sandbox", "Seen in the sandbox"), ("File", "Found in the file"), ("Code", "Possible, from its code"),
        ("Emulation", "Guess from the emulator")) if any(t["seen"][0][0] == source for t in techniques))
    return _section("attack", "MITRE ATT&CK", f"<p class='legend'>{legend}</p>", _matrix(techniques),
                    "<h3>Each technique</h3>" + "".join(map(_technique, techniques)), count=len(techniques))


def _links(run_dir, results):
    links = [(path, text) for path, text in (
        ("network_report.html", "Every connection and DNS lookup"),
        ("process_tree.html", "Every program that ran, with Windows' own"),
        ("recording.webm", "Video"),
        ("network_nic1.pcap", "Packets, adapter 1 (Wireshark)"),
        ("network_nic2.pcap", "Packets, adapter 2 (Wireshark)"),
        ("dropped_files.json", "Programs it left behind"),
        ("scores.json", "All scores")) if (results / path).exists()]
    return _section("evidence", "Evidence", "<ul class='links'>" + "".join(
        f"<li><a href='{path}'>{_e(text)}</a></li>" for path, text in links)
        # The console serves this folder only, so these are places and not links.
        + "".join(f"<li>{_e(text)}: <code>{_e((Path(run_dir) / item).resolve())}</code></li>"
                  for item, text in (
                      ("artifacts", "Files from the sandbox (do not open on this PC)"),
                      ("static", "Static analysis output"), ("run.json", "Run log and file hashes"))
                  if (Path(run_dir) / item).exists()) + "</ul>")


def render_report(run_dir, run, network=None, notes=(), indicators=()):
    """``run`` is the content of run.json; ``network`` that of network_report.json."""
    results = Path(run_dir) / RESULTS
    scores, intake = run.get("scores") or {}, run.get("intake") or {}
    static, dynamic = scores.get("static") or {}, scores.get("dynamic") or {}
    sample, checks = run.get("sample") or {}, static.get("file_checks") or {}
    name = intake.get("file_name") or sample.get("guest_name") or sample.get("name") or "sample"
    timeline = run.get("timeline") or []
    started = (timeline[0].get("ts_utc") if timeline else "") or ""
    launch = next((t.get("ts_utc") for t in timeline if t.get("step") == "launch"), None)
    story = [s for s in run.get("screens") or [] if (results / s["file"]).is_file()]
    screens = story or [{"file": file, "title": title} for file, title in (
        ("host_before.png", "Before"), ("host_after.png", "After")) if (results / file).is_file()]

    notes = list(notes)
    if run.get("error"):
        notes.append(f"The run ended with an error: {run['error']}")
    if dynamic.get("warning"):
        notes.append(dynamic["warning"])
    if run.get("status") in ("running", "interrupted"):
        notes.append("This analysis did not finish. Nothing here is a final result.")

    signature = static.get("signature") or {}
    origin = (intake.get("assessment") or {}).get("origin") or {}
    facts = _facts([
        ("Type", checks.get("label") or "Windows program"),
        ("Size", _size(intake.get("file_size")) if intake.get("file_size") else None),
        ("Publisher", signature.get("signer") if signature.get("valid") else "no valid signature"
         if not checks else None),
        ("Found on", intake.get("host")), ("Downloaded from", str(origin.get("url") or "").strip("\0 ")),
        ("Analysed", f"{started[:16].replace('T', ' ')} UTC" if started else None),
        ("Sandbox run", f"{run.get('duration')} s, {'with' if run.get('internet') else 'without'} internet access"
         if run.get("detonation_approved") else "no"),
        ("SHA-256", sample.get("sha256") or intake.get("sha256")),
        ("SHA-1", sample.get("sha1")), ("MD5", sample.get("md5")),
    ])
    processes, tree = _processes(results, network, launch)
    signals = sorted(dynamic.get("signals") or [], key=lambda s: -(s.get("points") or 0))
    moments = _moments(run_dir, processes, launch) if launch else []
    sections = [s for s in (
        _file_checks(checks),
        _section("picture", "The picture", "<figure class='preview'><img src='sample_preview.png' "
                                           "alt='Copy of the picture'></figure>")
        if (results / "sample_preview.png").is_file() else None,
        _behaviour(run, dynamic, signals, tree),
        _attack(mitre.collect(static, dynamic)),
        _iocs(results, indicators),
        _screen(results, screens),
        _section("timeline", "Timeline", _table(("Time", "Event", "Detail"), moments, "")) if moments else None,
        _network(results, network),
        _threat_intel(static.get("threat_intel")),
        _static_findings(static),
        _emulation(static.get("emulation")),
        _links(run_dir, results)) if s]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(name)} - EDR report</title>
<style>{STYLE}</style></head><body>
<nav><a href="#summary">Summary</a>{''.join(f"<a href='#{a}'>{_e(t)}</a>" for a, t, _b in sections)}</nav>
<main>
{''.join(f"<p class='note'>{_e(note)}</p>" for note in notes)}
{_verdict(threat_assess(scores), name)}
{facts}
{''.join(body for _a, _t, body in sections)}
<p class="muted">Generated {datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d %H:%M} UTC</p>
</main></body></html>"""


STYLE = """
:root{color-scheme:light dark;--bg:#f4f6f8;--card:#fff;--ink:#17202a;--soft:#5a6875;--line:#dde3e9;
--low:#1f7a4d;--medium:#b26a00;--high:#b3261e;--none:#7b8894;--link:#1558b0}
@media(prefers-color-scheme:dark){:root{--bg:#12161b;--card:#1b2129;--ink:#e6eaee;--soft:#9aa7b4;--line:#2d3641;
--low:#4cc38a;--medium:#f0a73a;--high:#ff7a70;--none:#8b98a5;--link:#7fb2ff}}
*{box-sizing:border-box}html{scroll-padding-top:1rem}
body{font:15px/1.55 system-ui,sans-serif;margin:0;color:var(--ink);background:var(--bg);
display:grid;grid-template-columns:190px minmax(0,960px);gap:2rem;justify-content:center;padding:1.5rem}
nav{position:sticky;top:1.5rem;align-self:start;display:flex;flex-direction:column;gap:.1rem}
nav a{color:var(--soft);text-decoration:none;padding:.3rem .6rem;border-radius:6px;font-size:.92rem}
nav a:hover,nav a:focus-visible{background:var(--card);color:var(--ink)}
a{color:var(--link)}h1{font-size:1.15rem;font-weight:500;margin:0;overflow-wrap:anywhere}
h2{font-size:1.15rem;margin:0 0 .6rem}h3{font-size:.95rem;margin:1.2rem 0 .4rem}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:1.2rem 1.3rem;margin:0 0 1rem}
.muted{color:var(--soft);margin:.3rem 0 .7rem}
.note{background:var(--card);border:1px solid var(--medium);border-radius:8px;padding:.6rem .9rem;margin:0 0 1rem}
.count{font-size:.8rem;font-weight:500;color:var(--soft);margin-left:.5rem}
.head{display:flex;gap:1.4rem;align-items:center}
.big{font-size:3.4rem;line-height:1;font-weight:700;margin:0;font-variant-numeric:tabular-nums}
.big small{font-size:1rem;font-weight:500;color:var(--soft)}.level{font-size:1.5rem;font-weight:700;margin:0}
.malicious .level,.malicious .big{color:var(--high)}.suspicious .level,.suspicious .big{color:var(--medium)}
.quiet .level,.quiet .big{color:var(--low)}
.scale{position:relative;height:12px;border-radius:6px;margin:1.2rem 0 .2rem;background:linear-gradient(to right,
var(--low) 0 40%,var(--medium) 40% 75%,var(--high) 75%)}
.scale i{position:absolute;top:-5px;width:6px;height:22px;margin-left:-3px;border-radius:3px;background:var(--ink);
box-shadow:0 0 0 2px var(--card)}
.ticks{position:relative;height:1.3rem;font-size:.78rem;color:var(--soft)}.ticks span{position:absolute}
.parts{list-style:none;padding:0;margin:1rem 0 0}
.parts li{display:grid;grid-template-columns:150px 110px 2.2rem 1fr;gap:.8rem;align-items:center;padding:.45rem 0;
border-top:1px solid var(--line)}
.bar{height:8px;border-radius:4px;background:var(--line);overflow:hidden}
.bar i{display:block;height:100%;background:var(--none)}
.bar.low i{background:var(--low)}.bar.medium i{background:var(--medium)}.bar.high i{background:var(--high)}
.num{text-align:right;font-variant-numeric:tabular-nums}
.two{display:flex;flex-wrap:wrap;gap:0 2.5rem}.two>div{flex:1 1 280px}.two ul{margin:0;padding-left:1.1rem}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:.7rem 1.4rem;margin:0 0 1rem;padding:0 .3rem}
.facts dt{font-size:.8rem;color:var(--soft)}.facts dd{margin:0;overflow-wrap:anywhere}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.2rem 0 .6rem}
th{font-size:.8rem;font-weight:600;color:var(--soft)}
th,td{text-align:left;vertical-align:top;padding:.45rem .8rem .45rem 0;border-bottom:1px solid var(--line);
white-space:pre-line;overflow-wrap:anywhere;min-width:4.5rem}
#timeline td:nth-child(2){min-width:9rem}
video{width:100%;max-height:70vh;border-radius:8px;background:#000;margin-bottom:1rem}
.shots{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:.8rem}
figure{margin:0}img{width:100%;border:1px solid var(--line);border-radius:6px;display:block}
figcaption{font-size:.82rem;color:var(--soft);margin-top:.2rem;font-variant-numeric:tabular-nums}.preview{max-width:420px}
code{font:.85rem ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
pre{font:.85rem ui-monospace,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;margin:.5rem 0}
.tree,.tree ul{list-style:none;margin:0;padding-left:1rem;border-left:1px solid var(--line)}
.tree li{margin:.4rem 0}.tree code{display:block;color:var(--soft)}
h4{font-size:.88rem;margin:.9rem 0 .2rem}.downloads a{margin-right:1rem}
.values td:first-child{font:.85rem ui-monospace,Consolas,monospace;width:55%}.values td:nth-child(2){min-width:7.5rem}
.matrix{display:flex;gap:.6rem;align-items:flex-start;padding-bottom:.5rem}
.matrix>div{flex:1 0 122px;max-width:230px}.matrix h4{margin:0 0 .4rem;color:var(--soft);font-weight:600}
.cell{display:block;text-decoration:none;color:var(--ink);font-size:.85rem;line-height:1.35;padding:.45rem .6rem;
margin-bottom:.4rem;background:var(--bg);border:1px solid var(--line);border-left:4px solid var(--none);border-radius:6px}
.cell b{display:block;font-size:.78rem;color:var(--soft)}.cell:hover,.cell:focus-visible{border-color:var(--link)}
.cell.high,.technique.high{border-left-color:var(--high)}.cell.medium,.technique.medium{border-left-color:var(--medium)}
.cell.low,.technique.low{border-left-color:var(--link)}
.legend{display:flex;flex-wrap:wrap;gap:.3rem 1.2rem;font-size:.85rem;color:var(--soft);margin:.2rem 0 .9rem}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:.4rem;background:var(--none)}
.legend .high{background:var(--high)}.legend .medium{background:var(--medium)}.legend .low{background:var(--link)}
.technique{border:1px solid var(--line);border-left:4px solid var(--none);border-radius:6px;padding:.55rem .9rem}
.technique:target{outline:2px solid var(--link)}.technique ul{margin:.2rem 0;padding-left:1.1rem}
.technique summary .muted{font-weight:400;font-size:.85rem;margin-left:.4rem}
details{margin:.6rem 0}summary{cursor:pointer;font-weight:600}.links{padding-left:1.1rem;margin:0}
@media(max-width:860px){body{grid-template-columns:minmax(0,1fr);padding:1rem;gap:.8rem}
nav{position:static;flex-direction:row;flex-wrap:wrap}
.parts li{grid-template-columns:1fr 80px 2rem}.parts li>span:last-child{grid-column:1/-1}}
@media print{nav,video{display:none}body{display:block}section{break-inside:avoid}}
"""


def write_report(run_dir, run, network=None, notes=()) -> Path:
    path = Path(run_dir) / RESULTS / REPORT
    items = iocs.collect(run_dir, run, network)
    iocs.write(path.parent, items)
    path.write_text(render_report(run_dir, run, network, notes, items), encoding="utf-8")
    return path
