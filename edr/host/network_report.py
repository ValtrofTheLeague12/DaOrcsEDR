"""Network report of a detonation: who the guest talked to, and which process did it.

Two independent sources are joined:

* **Packets**, captured by VirtualBox outside the guest (``network_nic*.pcap``).
  Complete, and out of the sample's reach, but a packet does not say which
  process sent it.
* **ETW Kernel-Network events**, recorded inside the guest (``events.jsonl``).
  They name the owning process but are rate-limited and can be tampered with.

Both describe a connection by the same protocol, addresses and ports, so that
tuple joins them. A connection seen in only one source is still listed.
"""
import datetime
import html
import ipaddress
import json
import math
import re
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from ..attribution import ProcessMap, iter_events, to_int
from .pcap_reader import PcapError, read_pcap

# Kernel-Network event ids: (protocol, direction). IPv6 ids are IPv4 + 16.
_ETW_IDS = {}
for _ids, _meaning in (((10, 26), ("tcp", "out")), ((11, 27), ("tcp", "in")),
                       ((12, 28), ("tcp", "connect")), ((13, 29), ("tcp", "close")),
                       ((14, 30), ("tcp", "retransmit")), ((15, 31), ("tcp", "accept")),
                       ((42, 58), ("udp", "out")), ((43, 59), ("udp", "in"))):
    for _id in _ids:
        _ETW_IDS[_id] = _meaning

USUAL_PORTS = {53, 80, 123, 443, 853, 8080, 8443}
LATERAL_PORTS = {22: "SSH", 135: "RPC", 139: "NetBIOS", 445: "SMB", 3389: "RDP", 5985: "WinRM"}
BEACON_MIN = 5
BEACON_JITTER = 0.25
BEACON_SHARE = 0.7
MAX_ROWS = 1000


def scope(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast or str(ip) == "255.255.255.255" or (
            ip.is_private and str(ip).endswith(".255")):
        return "broadcast"
    if ip.is_link_local or ip.is_private:
        return "private"
    return "public"


def _etw_flows(events):
    """{(proto, local ip, local port, remote ip, remote port): {...}}"""
    flows = {}
    for event in events:
        data = event["data"]
        if event.get("sensor") != "etw" or "Kernel-Network" not in str(data.get("provider")):
            continue
        meaning = _ETW_IDS.get(to_int(data.get("event_id")))
        if meaning is None or not data.get("saddr") or not data.get("daddr"):
            continue
        here = str(data["saddr"]), to_int(data.get("sport"))
        there = str(data["daddr"]), to_int(data.get("dport"))
        if meaning == ("udp", "in"):
            here, there = there, here       # a received datagram names its sender first
        key = (meaning[0], *here, *there)
        flow = flows.setdefault(key, {"pids": Counter(), "bytes_out": 0, "bytes_in": 0,
                                      "accepted": False, "first": event.get("ts_utc")})
        # The header's process id is whoever happened to be running when the
        # packet was handled (often 0). The PID field is the socket's owner.
        pid = to_int(data.get("PID"))
        if pid is not None:
            flow["pids"][pid] += 1
        if meaning[1] in ("out", "in"):
            flow["bytes_" + meaning[1]] += to_int(data.get("size")) or 0
        if meaning[1] == "accept":
            flow["accepted"] = True
    return flows


def _dns_owners(events):
    owners = defaultdict(set)
    for event in events:
        data = event["data"]
        if event.get("sensor") == "etw" and "DNS-Client" in str(data.get("provider")):
            name, pid = data.get("QueryName"), to_int(event.get("pid"))
            if name and pid:
                owners[str(name).rstrip(".").lower()].add(pid)
    return owners


def _entropy(text):
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0


def looks_generated(name):
    """Rough test for algorithm-generated host names (DGA)."""
    labels = name.rstrip(".").split(".")
    if len(labels) < 2 or name.endswith((".arpa", ".local")):
        return False
    label = labels[-2]
    if len(label) < 12 or label.startswith("xn--") or "-" in label:
        return False
    vowels = sum(char in "aeiou" for char in label) / len(label)
    digits = sum(char.isdigit() for char in label) / len(label)
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz0-9]+", label)), default=0)
    return _entropy(label) > 3.2 and (vowels < 0.22 or digits > 0.3) and run >= 5


def _actor(flow):
    """Who to count a connection for. The sample's processes count as one: a
    script calling home starts a new curl.exe every time."""
    return "sample" if flow["of_sample"] else flow["pid"]


def _beacons(flows):
    """Repeated connections to one destination at a steady interval."""
    groups = defaultdict(list)
    for flow in flows:
        if flow["direction"] == "outbound" and flow["first_ts"] and flow["scope"] != "broadcast" \
                and flow["remote_port"] != 53:
            groups[(flow["remote"], flow["remote_port"], _actor(flow))].append(flow["first_ts"])
    found = []
    for (remote, port, actor), times in groups.items():
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        if len(times) < BEACON_MIN:
            continue
        # Most gaps near the median, not a small deviation overall: the first
        # contact or one slow reply must not hide an otherwise steady rhythm.
        usual = statistics.median(gaps)
        steady = sum(abs(gap - usual) <= BEACON_JITTER * usual for gap in gaps)
        if usual >= 1 and steady >= BEACON_MIN - 1 and steady / len(gaps) >= BEACON_SHARE:
            found.append({"remote": remote, "port": port, "actor": actor,
                          "connections": len(times), "interval_seconds": round(usual, 1)})
    return found


def _findings(flows, dns, beacons):
    """Named observations. ``of_sample`` is True only with proof of ownership."""
    found = []

    def add(rule, points, description, evidence, items):
        found.append({"rule": rule, "points": points, "description": description,
                      "evidence": evidence, "of_sample": any(i.get("of_sample") for i in items)})

    def grouped(test):
        """Split matches so the sample's own traffic is never mixed with noise."""
        for owned in (True, False):
            items = [f for f in flows if f["of_sample"] == owned
                     and f["direction"] == "outbound" and test(f)]
            if items:
                yield items

    def targets(items):
        return sorted({f"{f['host'] or f['remote']}:{f['remote_port']}" for f in items})[:10]

    for items in grouped(lambda f: f["scope"] == "public"):
        add("external_connection", 5, "Contacted addresses on the internet", targets(items), items)
    for items in grouped(lambda f: f["scope"] == "public" and f["proto"] == "tcp"
                         and f["remote_port"] not in USUAL_PORTS):
        add("unusual_port", 10, "Connected to the internet on an uncommon port",
            targets(items), items)
    for items in grouped(lambda f: f["scope"] == "public" and f["proto"] == "tcp"
                         and not f["host"] and f["source"] != "guest events"):
        add("no_hostname", 10, "Connected to an IP address that no DNS lookup, HTTP header or "
            "TLS handshake gave a name for", targets(items), items)
    for items in grouped(lambda f: (f["http"] or {}).get("executable")):
        add("executable_download", 30, "Downloaded a Windows executable over HTTP",
            [f"http://{f['http']['host'] or f['remote']}{f['http']['path']}" for f in items][:10],
            items)
    for items in grouped(lambda f: (f["http"] or {}).get("method") == "POST"
                         and f["scope"] == "public"):
        add("cleartext_post", 10, "Sent data in an unencrypted HTTP POST", targets(items), items)
    for items in grouped(lambda f: f["scope"] == "public"
                         and f["bytes_out"] > 1_000_000 and f["bytes_out"] > 5 * f["bytes_in"]):
        add("bulk_upload", 20, "Sent far more data than it received", targets(items), items)
    for items in grouped(lambda f: f["remote_port"] in LATERAL_PORTS and f["scope"] == "private"):
        hosts = {f["remote"] for f in items}
        if len(hosts) >= 3:
            add("lateral_scan", 30, f"Tried remote-access services on {len(hosts)} internal hosts",
                targets(items), items)
    for beacon in beacons:
        items = [f for f in flows if f["remote"] == beacon["remote"]
                 and f["remote_port"] == beacon["port"] and _actor(f) == beacon["actor"]]
        add("beaconing", 25, "Repeated connections at a steady interval",
            [f"{beacon['remote']}:{beacon['port']} - {beacon['connections']} connections, "
             f"every {beacon['interval_seconds']} s"], items)
    for owned in (True, False):
        names = sorted({q["name"] for q in dns if q["generated"] and q["of_sample"] == owned})
        if names:
            add("generated_domain", 15, "Looked up names that resemble generated (DGA) domains",
                names[:10], [{"of_sample": owned}])
    failed = [q for q in dns if q["of_sample"] and q["rcode"] == 3]
    if len({q["name"] for q in failed}) >= 10:
        add("many_failed_lookups", 20, "Many lookups of names that do not exist",
            sorted({q["name"] for q in failed})[:10], failed)
    return found


def build_network_report(run_dir, sample_name=None, control=(), capture_dir=None):
    """Join captures and guest events.

    ``control`` lists ``(remote ip, remote port or None, guest port or None)``
    for the lab's own channels (EDR gateway, SSH), which are counted separately
    and never treated as the sample's behaviour.
    """
    run_dir = Path(run_dir)
    events = list(iter_events(run_dir / "events.jsonl"))
    processes = ProcessMap(events, sample_name)
    etw, owners = _etw_flows(events), _dns_owners(events)

    captures, raw_flows, dns = [], [], []
    for path in sorted(Path(capture_dir or run_dir).glob("network_nic*.pcap")):
        try:
            parsed = read_pcap(path)
        except (PcapError, OSError) as exc:
            captures.append({"file": path.name, "error": str(exc)})
            continue
        captures.append({"file": path.name, **parsed["stats"]})
        raw_flows += parsed["flows"]
        dns += parsed["dns"]

    # Addresses of the guest: whatever ETW calls local, plus DNS clients.
    local = {key[1] for key in etw if scope(key[1]) != "broadcast"} | {q["client"] for q in dns}
    names = defaultdict(set)
    for query in dns:
        for answer in query["answers"]:
            names[answer].add(query["name"])

    flows, used = [], set()

    def add(flow, owner, source):
        pid = owner["pids"].most_common(1)[0][0] if owner and owner["pids"] else None
        http, sni = flow.get("http"), flow.get("tls_sni")
        host = sni or (http or {}).get("host") or ", ".join(sorted(names[flow["remote"]])[:3])
        is_control = any(
            flow["remote"] == address and (remote_port is None or remote_port == flow["remote_port"])
            and (guest_port is None or guest_port == flow["local_port"])
            for address, remote_port, guest_port in control)
        flows.append({**flow, "host": host, "pid": pid, "process": processes.name(pid),
                      "of_sample": pid in processes.sample_pids, "control": is_control,
                      "scope": scope(flow["remote"]), "source": source})

    for raw in raw_flows:
        forward = (raw["proto"], raw["src"], raw["sport"], raw["dst"], raw["dport"])
        backward = (raw["proto"], raw["dst"], raw["dport"], raw["src"], raw["sport"])
        # Inbound when ETW or the known guest addresses say the opener is remote.
        inbound = backward in etw or (raw["dst"] in local and raw["src"] not in local)
        key = backward if inbound else forward
        used.add(key)
        flow = {"proto": raw["proto"], "direction": "inbound" if inbound else "outbound",
                "local": key[1], "local_port": key[2], "remote": key[3], "remote_port": key[4],
                "bytes_out": raw["bytes_in" if inbound else "bytes_out"],
                "bytes_in": raw["bytes_out" if inbound else "bytes_in"],
                **{k: raw[k] for k in ("first_ts", "last_ts", "established", "reset",
                                       "tls_sni", "http")}}
        add(flow, etw.get(key), "both" if key in etw else "packets")
    for key, seen in etw.items():
        if key not in used:
            add({"proto": key[0], "direction": "inbound" if seen["accepted"] else "outbound",
                 "local": key[1], "local_port": key[2], "remote": key[3], "remote_port": key[4],
                 "bytes_out": seen["bytes_out"], "bytes_in": seen["bytes_in"],
                 "first_ts": None, "last_ts": None, "established": True, "reset": False,
                 "tls_sni": None, "http": None}, seen, "guest events")

    for query in dns:
        # Tools such as nslookup skip the Windows resolver, so also ask who
        # owned the socket the query left from.
        sender = etw.get(("udp", query["client"], query["sport"], query["server"], 53))
        pids = owners.get(query["name"], set()) | set(sender["pids"] if sender else ())
        query["processes"] = sorted({processes.name(pid) for pid in pids})
        query["of_sample"] = bool(pids & processes.sample_pids)
        query["generated"] = looks_generated(query["name"])

    traffic = [f for f in flows if not f["control"] and f["scope"] != "loopback"]
    beacons = _beacons(traffic)
    traffic.sort(key=lambda f: (not f["of_sample"], f["scope"] != "public", -f["bytes_out"]))
    readable = [c for c in captures if "error" not in c]
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "sample": sample_name,
        "sample_executed": processes.sample_executed,
        "sample_pids": sorted(processes.sample_pids),
        "captures": captures,
        "coverage": {
            # False: events were still queued in the guest when it was reset.
            "guest_finished": any(e.get("type") == "agent_stopped" for e in events),
            "packets": sum(c["packets"] for c in readable),
            "packet_capture": bool(readable),
            "guest_connections": len(etw),
            "lab_control_connections": len(flows) - len(
                [f for f in flows if not f["control"]]),
        },
        "totals": {"connections": len(traffic),
                   "sample_connections": sum(f["of_sample"] for f in traffic),
                   "unattributed_connections": sum(f["pid"] is None for f in traffic),
                   "dns_lookups": len(dns)},
        "findings": _findings(traffic, dns, beacons),
        "connections": traffic[:MAX_ROWS],
        "connections_omitted": max(0, len(traffic) - MAX_ROWS),
        "dns": dns[:MAX_ROWS],
    }


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------


def _e(value):
    return html.escape(str(value if value is not None else ""))


def _size(value):
    for unit in ("B", "KiB", "MiB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def _table(headers, rows, empty):
    if not rows:
        return f"<p class='muted'>{_e(empty)}</p>"
    head = "".join(f"<th scope='col'>{_e(h)}</th>" for h in headers)
    body = "".join(
        f"<tr{' class=sample' if mine else ''}>" + "".join(f"<td>{_e(c)}</td>" for c in cells)
        + "</tr>" for mine, cells in rows)
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def render_html(report):
    notes = []
    if report["sample_executed"] is False:
        notes.append("The sample was never seen starting. The traffic below is Windows background "
                     "activity and says nothing about the sample.")
    if report["sample_executed"] and not report["coverage"]["guest_finished"]:
        notes.append("The guest sensors did not keep up, so connections made by the sample may be "
                     "listed without a process. Check the unattributed ones by hand.")
    if not report["coverage"]["packet_capture"]:
        notes.append("No packet capture is available for this run. The report uses guest events "
                     "only: no DNS answers, host names or exact timing, and a capable sample can "
                     "hide from it.")
    if any(c.get("truncated") for c in report["captures"]):
        notes.append("A capture ends in a partial packet; its last moments may be missing.")
    if report["connections_omitted"]:
        notes.append(f"{report['connections_omitted']} further connections are not listed.")

    findings = [(f["of_sample"], (
        "Sample" if f["of_sample"] else "Other / unknown process", f["description"],
        "\n".join(f["evidence"]))) for f in
        sorted(report["findings"], key=lambda f: (not f["of_sample"], -f["points"]))]
    connections = []
    for f in report["connections"]:
        detail = ""
        if f["http"]:
            detail = f"{f['http']['method']} {f['http']['path']} -> {f['http']['status'] or 'no reply'}"
        elif f["tls_sni"] is not None:
            detail = "TLS"
        if f["reset"]:
            detail += " (reset)"
        elif not f["established"]:
            detail += " (no answer)"
        connections.append((f["of_sample"], (
            f"{f['process'] or 'unknown'} ({f['pid']})" if f["pid"] is not None else "unknown",
            "in" if f["direction"] == "inbound" else "out", f["host"] or "-",
            f"{f['remote']}:{f['remote_port']}", f["proto"].upper(), _size(f["bytes_out"]),
            _size(f["bytes_in"]), detail.strip() or "-", f["source"])))
    dns = [(q["of_sample"], (
        q["name"], q["type"], ", ".join(q["answers"]) or
        {None: "no answer", 3: "does not exist", 0: "empty"}.get(q["rcode"], f"error {q['rcode']}"),
        ", ".join(q["processes"]) or "unknown")) for q in report["dns"]]
    totals = report["totals"]
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EDR network report</title>
<style>
body{{font:14px/1.45 system-ui,sans-serif;margin:2rem;color:#17202a;background:#f5f7fa}}
h1{{margin-bottom:.2rem}} h2{{margin:2rem 0 .5rem;font-size:1.1rem}} .muted{{color:#52616b}}
.note{{background:#fff4d6;border:1px solid #e0c266;border-radius:6px;padding:.6rem .8rem}}
.scroll{{overflow-x:auto;background:#fff;border:1px solid #d5dce3;border-radius:6px}}
table{{border-collapse:collapse;width:100%}}
th,td{{text-align:left;vertical-align:top;padding:.4rem .7rem;border-bottom:1px solid #e6ebf0;
white-space:pre-line;overflow-wrap:anywhere}}
th{{color:#52616b;font-weight:600}} tr.sample{{background:#fdecea}}
</style></head><body>
<h1>EDR network report</h1>
<p class="muted">Sample {_e(report['sample'] or 'n/a')} · {totals['connections']} connections
({totals['sample_connections']} by the sample, {totals['unattributed_connections']} with no known process) ·
{totals['dns_lookups']} DNS lookups · {report['coverage']['packets']} packets captured ·
{report['coverage']['lab_control_connections']} lab control connections left out</p>
{''.join(f"<p class='note'>{_e(n)}</p>" for n in notes)}
<p class="muted">Shaded rows belong to the sample or a process it started.</p>
<h2>Findings</h2>
{_table(("Who", "Observation", "Evidence"), findings, "Nothing notable was observed.")}
<h2>Connections</h2>
{_table(("Process (PID)", "Dir", "Host", "Address", "Proto", "Sent", "Received", "Detail", "Seen in"),
        connections, "No connections were recorded.")}
<h2>DNS lookups</h2>
{_table(("Name", "Type", "Answer", "Process"), dns, "No DNS lookups were captured.")}
</body></html>"""


def write_network_report(run_dir, sample_name=None, control=(), out_dir=None):
    """With ``out_dir``, the captures are read from there and the report goes there too."""
    out_dir = Path(out_dir or run_dir)
    report = build_network_report(run_dir, sample_name, control, out_dir)
    (out_dir / "network_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (out_dir / "network_report.html").write_text(render_html(report), encoding="utf-8")
    return report
