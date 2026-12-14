"""Build a self-contained process tree report from the guest event log."""
import datetime
import html
import json
from pathlib import Path


def _read_processes(events_path: Path):
    processes = {}
    with events_path.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("sensor") != "process":
                continue
            kind, data = event.get("type"), event.get("data") or {}
            instance_id = data.get("instance_id")
            if not instance_id:
                continue
            proc = processes.setdefault(instance_id, {
                "instance_id": instance_id,
                "pid": data.get("pid", event.get("pid")),
                "ppid": data.get("ppid"),
                "parent_instance_id": data.get("parent_instance_id"),
                "name": data.get("name", "unknown"),
                "exe": data.get("exe"),
                "cmdline": data.get("cmdline", ""),
                "started_at": None,
                "ended_at": None,
                "end_reason": None,
                "samples": 0,
                "latest": {},
                "peak_cpu_pct": 0.0,
                "peak_rss_bytes": 0,
            })
            if kind in ("process_observed", "process_start"):
                proc.update({
                    "pid": data.get("pid", proc["pid"]),
                    "ppid": data.get("ppid", proc["ppid"]),
                    "parent_instance_id": data.get("parent_instance_id", proc["parent_instance_id"]),
                    "name": data.get("name", proc["name"]),
                    "exe": data.get("exe", proc["exe"]),
                    "cmdline": data.get("cmdline", proc["cmdline"]),
                    "started_at": event.get("ts_utc"),
                })
            elif kind == "process_metrics":
                proc["samples"] += 1
                proc["latest"] = {key: value for key, value in data.items()
                                  if key not in ("instance_id", "pid")}
                proc["peak_cpu_pct"] = max(proc["peak_cpu_pct"], data.get("cpu_pct") or 0)
                proc["peak_rss_bytes"] = max(proc["peak_rss_bytes"], data.get("rss_bytes") or 0)
            elif kind == "process_exit":
                proc["ended_at"] = event.get("ts_utc")
                proc["end_reason"] = data.get("reason")
    return sorted(processes.values(), key=lambda p: (p["pid"] or 0, p["instance_id"]))


def _format_bytes(value):
    if value is None:
        return "n/a"
    value = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(value) < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
        value /= 1024


def _render_node(proc, children, ancestors):
    instance_id = proc["instance_id"]
    if instance_id in ancestors:
        return ""
    latest = proc["latest"]
    cpu = latest.get("cpu_pct")
    rss = latest.get("rss_bytes")
    title = f'{proc["name"]} (PID {proc["pid"]})'
    details = [
        ("PID / PPID", f'{proc["pid"]} / {proc["ppid"] if proc["ppid"] is not None else "?"}'),
        ("Executable", proc["exe"] or "n/a"),
        ("Command line", proc["cmdline"] or "n/a"),
        ("CPU", f'{cpu if cpu is not None else "n/a"}% latest; {proc["peak_cpu_pct"]}% peak; '
                f'{latest.get("cpu_seconds", "n/a")} s cumulative'),
        ("Memory", f'{_format_bytes(rss)} working set; {_format_bytes(latest.get("vms_bytes"))} virtual; '
                   f'{_format_bytes(proc["peak_rss_bytes"])} peak working set'),
        ("I/O", f'read {_format_bytes(latest.get("read_bytes_total"))} total '
                f'({_format_bytes(latest.get("read_bytes_per_sec"))}/s); '
                f'write {_format_bytes(latest.get("write_bytes_total"))} total '
                f'({_format_bytes(latest.get("write_bytes_per_sec"))}/s)'),
        ("Threads / handles", f'{latest.get("threads", "n/a")} / {latest.get("handles", "n/a")}'),
        ("Samples", str(proc["samples"])),
        ("Observed start / end", f'{proc["started_at"] or "n/a"} / {proc["ended_at"] or "not observed to exit"}'),
    ]
    if proc["end_reason"]:
        details.append(("End observation", proc["end_reason"]))
    summary = (f'<summary><strong>{html.escape(title)}</strong>'
               f'<span class="metrics">CPU {html.escape(str(cpu if cpu is not None else "n/a"))}% · '
               f'RAM {html.escape(_format_bytes(rss))} · {proc["samples"]} samples</span></summary>')
    rendered = ["<li><details open>", summary, "<dl>"]
    for label, value in details:
        rendered.append(f"<dt>{html.escape(label)}</dt><dd>{html.escape(str(value))}</dd>")
    rendered.append("</dl>")
    nested = [child for child in children.get(instance_id, []) if child["instance_id"] not in ancestors]
    if nested:
        rendered.append("<ul>")
        next_ancestors = ancestors | {instance_id}
        rendered.extend(_render_node(child, children, next_ancestors) for child in nested)
        rendered.append("</ul>")
    rendered.append("</details></li>")
    return "".join(rendered)


def write_process_tree(run_dir, out_dir=None):
    run_dir = Path(run_dir)
    out_dir = Path(out_dir or run_dir)
    processes = _read_processes(run_dir / "events.jsonl") if (run_dir / "events.jsonl").exists() else []
    by_id = {proc["instance_id"]: proc for proc in processes}
    children, roots = {}, []
    for proc in processes:
        parent_id = proc["parent_instance_id"]
        if parent_id in by_id and parent_id != proc["instance_id"]:
            children.setdefault(parent_id, []).append(proc)
        else:
            roots.append(proc)
    roots.sort(key=lambda proc: (proc["pid"] or 0, proc["instance_id"]))
    data = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "process_count": len(processes),
        "processes": processes,
    }
    (out_dir / "process_tree.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    tree = "".join(_render_node(proc, children, set()) for proc in roots)
    if not tree and processes:
        tree = "".join(_render_node(proc, children, set()) for proc in processes)
    if not tree:
        tree = "<p>No process telemetry was recorded for this run.</p>"
    page = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EDR process tree</title>
<style>
body{{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#17202a;background:#f5f7fa}}
h1{{margin-bottom:.2rem}} .summary{{color:#52616b;margin:0 0 1.5rem}}
ul{{list-style:none;border-left:1px solid #bdc7d1;margin:.25rem 0 .25rem .7rem;padding-left:1rem}}
li{{margin:.4rem 0}} details{{background:white;border:1px solid #d5dce3;border-radius:6px;padding:.6rem}}
summary{{cursor:pointer}} .metrics{{font-weight:normal;color:#52616b;margin-left:.8rem}}
dl{{display:grid;grid-template-columns:150px minmax(0,1fr);gap:.2rem .8rem;margin:.75rem 0 0}}
dt{{font-weight:600;color:#52616b}} dd{{margin:0;overflow-wrap:anywhere;white-space:pre-wrap}}
code{{overflow-wrap:anywhere}}
</style></head><body>
<h1>EDR process tree</h1>
<p class="summary">{len(processes)} process instances · resource values are latest sample and observed peak ·
generated {html.escape(data["generated_at"])}</p>
{("<ul>" + tree + "</ul>") if processes else tree}
</body></html>"""
    (out_dir / "process_tree.html").write_text(page, encoding="utf-8")
    return {"process_count": len(processes), "json": "process_tree.json", "html": "process_tree.html"}
