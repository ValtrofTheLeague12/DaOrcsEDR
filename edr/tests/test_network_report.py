"""Packet capture parsing, process attribution and network scoring (no VM needed).

    python tests/test_network_report.py
"""
import json
import random
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.guest.etw_collector import EtwCollector                        # noqa: E402
from edr.host.bridge import handle_message                              # noqa: E402
from edr.host.network_report import looks_generated, write_network_report  # noqa: E402
from edr.host.orchestrator import guest_file_name                       # noqa: E402
from edr.host.pcap_reader import parse_client_hello, read_pcap          # noqa: E402
from edr.scoring import score_dynamic_events                            # noqa: E402

# Routable addresses: Python counts the documentation ranges as private.
GUEST, HOST, DNS, EVIL, CDN = "10.0.2.15", "192.168.56.1", "8.8.8.8", "45.77.1.9", "151.101.1.1"


def ip(src, dst, protocol, body):
    return (b"\0" * 12 + b"\x08\0" + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64,
            protocol, 0) + socket.inet_aton(src) + socket.inet_aton(dst) + body)


def tcp(src, sport, dst, dport, seq, flags, data=b""):
    return ip(src, dst, 6, struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 0x50, flags,
                                       8192, 0, 0) + data)


def udp(src, sport, dst, dport, data):
    return ip(src, dst, 17, struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data)


def qname(name):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"


def dns_pair(name, answer, ident, sport):
    question = qname(name) + struct.pack(">HH", 1, 1)
    reply = struct.pack(">HHHHHH", ident, 0x8180 if answer else 0x8183, 1, bool(answer), 0, 0) + question
    if answer:
        reply += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(answer)
    return [udp(GUEST, sport, DNS, 53, struct.pack(">HHHHHH", ident, 0x100, 1, 0, 0, 0) + question),
            udp(DNS, 53, GUEST, sport, reply)]


def client_hello(host):
    name = host.encode()
    sni = struct.pack(">HBH", len(name) + 3, 0, len(name)) + name
    # A large extension first, as browsers send, so the name lands in packet two.
    extensions = struct.pack(">HH", 51, 1500) + b"k" * 1500 + struct.pack(">HH", 0, len(sni)) + sni
    body = (b"\x03\x03" + b"r" * 32 + b"\0" + struct.pack(">H", 2) + b"\x13\x01" + b"\x01\0"
            + struct.pack(">H", len(extensions)) + extensions)
    shake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack(">H", len(shake)) + shake


def connection(sport, dst, dport, request, reply=b""):
    """SYN, SYN-ACK, request (in two segments, out of order), reply."""
    half = min(1400, len(request))
    packets = [tcp(GUEST, sport, dst, dport, 100, 0x02), tcp(dst, dport, GUEST, sport, 900, 0x12)]
    if len(request) > half:
        packets.append(tcp(GUEST, sport, dst, dport, 101 + half, 0x18, request[half:]))
    if request:
        packets.append(tcp(GUEST, sport, dst, dport, 101, 0x18, request[:half]))
    if reply:
        packets.append(tcp(dst, dport, GUEST, sport, 901, 0x18, reply))
    return packets


def write_pcap(path, timed, tail=b""):
    with open(path, "wb") as stream:
        stream.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, packet in timed:
            stream.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(packet), len(packet)) + packet)
        stream.write(tail)


def etw(event_id, pid, remote, rport, lport, header_pid=0):
    return {"sensor": "etw", "type": "etw_event", "pid": header_pid, "data": {
        "provider": "Microsoft-Windows-Kernel-Network", "event_id": event_id, "PID": str(pid),
        "size": "10", "saddr": GUEST, "sport": str(lport), "daddr": remote, "dport": str(rport)}}


def start(pid, parent, name, command=""):
    return {"sensor": "process", "type": "process_start", "pid": pid, "data": {
        "pid": pid, "ppid": parent, "name": name, "cmdline": command, "instance_id": f"{pid}:1"}}


def etw_start(pid, parent, name):
    return {"sensor": "etw", "type": "etw_event", "pid": parent, "data": {
        "provider": "Microsoft-Windows-Kernel-Process", "event_id": 1, "ProcessID": str(pid),
        "ParentProcessID": str(parent), "ImageName": "\\Device\\HarddiskVolume1\\x\\" + name}}


def write_events(run, events):
    (run / "events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")


def test_report(run):
    packets = []

    def at(ts, items):
        packets.extend((ts + i * 0.01, p) for i, p in enumerate(items))

    at(1000, dns_pair("files.example.com", CDN, 7, 50001))
    at(1001, dns_pair("xkqzvbnwrtplmsdf.com", None, 8, 50002))
    at(1002, connection(40001, CDN, 443, client_hello("files.example.com")))
    at(1003, connection(40002, EVIL, 80, b"GET /a.exe HTTP/1.1\r\nHost: " + EVIL.encode() + b"\r\n\r\n",
                        b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\nMZ\x90\0"))
    for i in range(6):                                       # beacon every 10 s
        at(1010 + i * 10, connection(41000 + i, EVIL, 4444, b"ping"))
    at(1004, connection(42000, HOST, 9444, b"telemetry"))    # the lab's own channel
    at(1005, connection(43000, "20.1.2.3", 443, client_hello("update.example.net")))
    packets.append((1100, b"\0" * 12 + b"\x08\0" + b"\x45"))  # malformed
    packets.sort(key=lambda item: item[0])
    write_pcap(run / "network_nic1.pcap", packets, tail=b"\1\2\3" * 9)

    write_events(run, [
        start(500, 4, "explorer.exe"), start(700, 500, "evil.exe"), etw_start(700, 500, "evil.exe"),
        etw_start(701, 700, "child.exe"),                    # too short-lived for polling
        etw(12, 701, EVIL, 80, 40002), etw(12, 900, "20.1.2.3", 443, 43000),
        *[etw(12, 700, EVIL, 4444, 41000 + i) for i in range(6)],
        etw(12, 700, "45.77.1.10", 8443, 44000),             # seen by the guest only
        {"sensor": "etw", "type": "etw_event", "pid": 700, "data": {
            "provider": "Microsoft-Windows-DNS-Client", "event_id": 3006,
            "QueryName": "xkqzvbnwrtplmsdf.com"}},
    ])
    report = write_network_report(run, "evil.exe", control=[(HOST, 9444, None)])
    by_port = {c["local_port"]: c for c in report["connections"]}

    assert by_port[40001]["tls_sni"] == "files.example.com", "SNI split over two segments"
    assert by_port[40002]["process"] == "child.exe" and by_port[40002]["of_sample"]
    assert by_port[40002]["http"]["executable"], "MZ body behind an image content type"
    assert by_port[40001]["pid"] is None and not by_port[40001]["of_sample"]
    assert by_port[44000]["source"] == "guest events" and by_port[41000]["source"] == "both"
    assert 42000 not in by_port and report["coverage"]["lab_control_connections"] == 1
    assert report["captures"][0]["truncated"] and report["captures"][0]["malformed"] == 1
    lookup = {q["name"]: q for q in report["dns"]}
    assert lookup["files.example.com"]["answers"] == [CDN]
    assert lookup["xkqzvbnwrtplmsdf.com"]["rcode"] == 3 and lookup["xkqzvbnwrtplmsdf.com"]["generated"]

    mine = {f["rule"] for f in report["findings"] if f["of_sample"]}
    other = {f["rule"] for f in report["findings"] if not f["of_sample"]}
    assert {"executable_download", "beaconing", "unusual_port", "generated_domain"} <= mine, mine
    assert "beaconing" not in other and "external_connection" in other

    score = score_dynamic_events(run / "events.jsonl", "evil.exe", report)
    assert score["score"] == 50 and score["coverage"]["sample_executed"] is True, score
    page = (run / "network_report.html").read_text(encoding="utf-8")
    assert "child.exe (701)" in page and "every 10.0 s" in page


def test_not_executed(run):
    """The real failure this caught: Windows showed "Open with" for x.bin."""
    write_events(run, [
        start(600, 500, "OpenWith.exe", r"C:\Windows\system32\OpenWith.exe E:\Samples\x.bin"),
        etw_start(600, 500, "OpenWith.exe"),
        {"sensor": "persistence", "type": "persistence_change", "data": {
            "key": r"task::Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask",
            "change": "modified"}},
        {"sensor": "persistence", "type": "file_dropped", "data": {
            "path": r"C:\Users\u\AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData\77",
            "change": "modified"}},
        {"sensor": "persistence", "type": "file_dropped", "data": {
            "path": r"C:\Users\u\AppData\LocalLow\Microsoft\CryptnetUrlCache\evil.dll",
            "change": "created"}},
    ])
    score = score_dynamic_events(run / "events.jsonl", "x.bin")
    assert score["score"] is None and score["label"] == "sample_not_executed"
    assert score["coverage"]["persistence_changes"] == 0
    assert score["coverage"]["dropped_files"] == 1, "a new file in a noisy folder still counts"
    assert "never seen starting" in (
        write_network_report(run, "x.bin") and (run / "network_report.html").read_text(encoding="utf-8"))


def test_hostile_input(run):
    """Whatever the bytes, parsing ends and does not raise."""
    rng = random.Random(1)
    seeds = [*dns_pair("a.example.com", CDN, 1, 5000),
             *connection(1, CDN, 443, client_hello("a.example.com"))]
    packets = []
    for i in range(4000):
        packet = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 8)):
            packet[rng.randrange(12, len(packet))] = rng.randrange(256)
        packets.append((i, bytes(packet[:rng.randint(1, len(packet))])))
    loop = struct.pack(">HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c\0\1\0\1"
    packets.append((5000, udp(GUEST, 5, DNS, 53, loop)))
    write_pcap(run / "fuzz.pcap", packets)
    assert read_pcap(run / "fuzz.pcap")["stats"]["packets"] > 3000   # cut below 14 bytes: skipped
    for size in range(200):
        parse_client_hello(client_hello("a.example.com")[:size])


def test_script_calling_home(run):
    """From a real run: each call is a new process, and the first gaps are uneven."""
    packets, events = [], [start(50, 4, "cmd.exe", r"cmd /c E:\Samples\s.cmd")]
    for i, ts in enumerate([101.8, 103.3, 112.8, 118.2, 123.5, 128.9, 134.2, 139.5]):
        packets += [(ts + j * .01, p) for j, p in enumerate(connection(40000 + i, EVIL, 80, b"x"))]
        events += [etw_start(60 + i, 50, "curl.exe"), etw(12, 60 + i, EVIL, 80, 40000 + i)]
    for i, ts in enumerate([100, 107, 109, 131, 138, 160]):          # irregular: not a beacon
        packets += [(ts + j * .01, p) for j, p in enumerate(connection(45000 + i, CDN, 80, b"x"))]
        events.append(etw(12, 50, CDN, 80, 45000 + i))
    packets += [(102 + j * .01, p) for j, p in enumerate(dns_pair("lookup.test", EVIL, 3, 51000))]
    events += [etw_start(90, 50, "nslookup.exe"), etw(42, 90, DNS, 53, 51000)]
    reply = etw(43, 90, GUEST, 51000, 53)
    reply["data"]["saddr"] = DNS
    events.append(reply)
    write_pcap(run / "network_nic1.pcap", sorted(packets, key=lambda item: item[0]))
    write_events(run, events)
    report = write_network_report(run, "s.cmd")
    beacons = [f for f in report["findings"] if f["rule"] == "beaconing"]
    assert len(beacons) == 1 and beacons[0]["of_sample"] and EVIL in beacons[0]["evidence"][0], beacons
    assert "every 5.3 s" in beacons[0]["evidence"][0] or "every 5.4 s" in beacons[0]["evidence"][0]
    assert all(c["local"] == GUEST for c in report["connections"]), "a UDP reply was turned round"
    assert len([c for c in report["connections"] if c["proto"] == "udp"]) == 1
    assert report["dns"][0]["processes"] == ["nslookup.exe"] and report["dns"][0]["of_sample"]


def test_small_parts(run):
    assert not looks_generated("settings-win.data.microsoft.com")
    assert not looks_generated("googleusercontent.com")

    pe = b"MZ" + b"\0" * 58 + (64).to_bytes(4, "little") + b"PE\0\0" + b"\0" * 18
    exe, dll = run / ("a" * 64 + ".bin"), run / "lib.bin"
    exe.write_bytes(pe + b"\x02\x01")
    dll.write_bytes(pe + b"\x02\x21")
    assert guest_file_name(exe) == "a" * 64 + ".bin.exe"
    assert guest_file_name(exe, r"..\..\my tool (1).exe") == "my_tool__1_.exe"
    assert guest_file_name(exe, "cv.pdf") == "cv.pdf.exe"
    assert guest_file_name(dll).endswith(".dll")

    sent = []
    sensor = EtwCollector({"providers": [{
        "name": "net", "guid": "7DD42A49-5329-4832-8DFD-43D979153A88",
        "rate_limit": 1, "always_ids": [12]}]}, lambda s, t, d, pid: sent.append((d["event_id"], pid)))

    def event(event_id, pid):
        return {"EventHeader": {"EventDescriptor": {"Id": event_id}, "ProcessId": 0,
                                "ProviderId": "{7DD42A49-5329-4832-8DFD-43D979153A88}"}, "PID": str(pid)}
    # The filter decides from the header, before the expensive decoding.
    sensor._by_raw[b"net"] = next(iter(sensor._by_guid.values()))
    now = (time.time() + 11644473600) * 1e7
    for event_id, pid in [(10, 77)] * 5 + [(12, 78)]:
        if sensor._wanted(b"net", event_id, now - 30e7):
            sensor._on_event(event(event_id, pid))
    assert sensor.status()["rate_limited"] == {"net": 4}
    assert 29 < sensor.status()["lag_seconds"] < 32
    sensor._on_event(event(12, sensor.my_pid))
    assert sent == [(10, 77), (12, 78)], sent

    class Refuses:
        def handle(self, _payload):
            raise ValueError("bad sample")
    for value in (None, b"\xff", b"[]", b'{"event": "agent_selftest"}',
                  b'{"event": "sample_start", "sha256": "x"}'):
        assert handle_message(Refuses(), None, value) is None


def main():
    for test in (test_report, test_not_executed, test_script_calling_home,
                 test_hostile_input, test_small_parts):
        with tempfile.TemporaryDirectory() as temp:
            test(Path(temp))
        print("OK ", test.__name__)


if __name__ == "__main__":
    main()
