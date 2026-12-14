"""Dependency-free reader for the packet captures VirtualBox writes.

Turns a capture into flows (one per connection) plus the readable parts of the
protocols malware uses most: DNS questions and answers, HTTP requests, and the
server name in a TLS handshake. Encrypted payloads stay encrypted; only the
handshake, which is sent in clear, is read.

Input is hostile: every packet may have been crafted by the sample. All lengths
are bounds-checked, a malformed packet is counted and skipped, and memory per
flow and the number of flows are capped.
"""
import ipaddress
import re
import struct

MAX_FLOWS = 20000
MAX_DNS = 20000
CLIENT_BYTES = 16 * 1024      # enough for a TLS ClientHello or HTTP headers
SERVER_BYTES = 4 * 1024
MAX_RECORD = 256 * 1024
MAX_TIMES = 2000
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}
_HTTP = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT) (\S{1,2048}) HTTP/1\.[01]\r\n")
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT",
              28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}


class PcapError(Exception):
    pass


def _text(raw):
    return raw.decode("latin-1").encode("ascii", "backslashreplace").decode("ascii")


class _Stream:
    """The first bytes of one TCP direction, put back in order."""

    def __init__(self, limit):
        self.limit, self.base, self.parts = limit, None, {}

    def add(self, seq, data):
        if not data:
            return
        if self.base is None:
            self.base = seq            # capture started mid-connection
        offset = (seq - self.base) & 0xFFFFFFFF
        if offset < self.limit and len(self.parts) < 64:
            current = self.parts.get(offset, b"")
            if len(data) > len(current):
                self.parts[offset] = bytes(data[:self.limit - offset])

    def data(self):
        out = bytearray()
        for offset in sorted(self.parts):
            if offset > len(out):
                break                  # gap: what follows cannot be trusted
            out[offset:offset + len(self.parts[offset])] = self.parts[offset]
        return bytes(out)


def _records(path, stats):
    with open(path, "rb") as stream:
        header = stream.read(24)
        if len(header) < 24 or header[:4] not in _MAGIC:
            raise PcapError(f"{path} is not a pcap file")
        endian, ticks = _MAGIC[header[:4]]
        if struct.unpack(endian + "I", header[20:24])[0] & 0xFFFF != 1:
            raise PcapError("only Ethernet captures are supported")
        while True:
            head = stream.read(16)
            if len(head) < 16:
                return
            sec, frac, captured, original = struct.unpack(endian + "IIII", head)
            if captured > MAX_RECORD:
                stats["truncated"] = True
                return
            data = stream.read(captured)
            if len(data) < captured:   # VM was powered off mid-write
                stats["truncated"] = True
                return
            yield sec + frac / ticks, data, original


def _ip_packet(frame):
    """Return (src, dst, protocol, payload) or None when it is not plain IP."""
    ethertype, offset = struct.unpack_from(">H", frame, 12)[0], 14
    while ethertype in (0x8100, 0x88A8):
        ethertype = struct.unpack_from(">H", frame, offset + 2)[0]
        offset += 4
    if ethertype == 0x0800:
        first, total = frame[offset], struct.unpack_from(">H", frame, offset + 2)[0]
        length = (first & 0x0F) * 4
        if first >> 4 != 4 or length < 20:
            raise ValueError("bad IPv4 header")
        if struct.unpack_from(">H", frame, offset + 6)[0] & 0x1FFF:
            return None                # later fragment: no ports in it
        src, dst = frame[offset + 12:offset + 16], frame[offset + 16:offset + 20]
        # total is 0 when the NIC splits large sends itself; use what is there.
        end = offset + total if total else len(frame)
        return (str(ipaddress.IPv4Address(src)), str(ipaddress.IPv4Address(dst)),
                frame[offset + 9], frame[offset + length:end])
    if ethertype == 0x86DD:
        size, protocol = struct.unpack_from(">HB", frame, offset + 4)
        src, dst = frame[offset + 8:offset + 24], frame[offset + 24:offset + 40]
        body = offset + 40
        end = body + size if size else len(frame)
        for _ in range(8):             # extension headers
            if protocol not in (0, 43, 44, 60):
                break
            if protocol == 44:
                if struct.unpack_from(">H", frame, body + 2)[0] & 0xFFF8:
                    return None
                protocol, body = frame[body], body + 8
            else:
                protocol, body = frame[body], body + (frame[body + 1] + 1) * 8
        return (str(ipaddress.IPv6Address(src)), str(ipaddress.IPv6Address(dst)),
                protocol, frame[body:end])
    return None


def _dns_name(message, offset):
    labels, end, jumps = [], None, 0
    while True:
        size = message[offset]
        if size & 0xC0 == 0xC0:
            if end is None:
                end = offset + 2
            offset = struct.unpack_from(">H", message, offset)[0] & 0x3FFF
            jumps += 1
            if jumps > 16:
                raise ValueError("DNS compression loop")
            continue
        offset += 1
        if size == 0:
            return ".".join(labels), end if end is not None else offset
        if size > 63 or len(labels) > 127 or offset + size > len(message):
            raise ValueError("bad DNS label")
        labels.append(_text(message[offset:offset + size]))
        offset += size


def parse_dns(message):
    ident, flags, questions, answers = struct.unpack_from(">HHHH", message, 0)
    if questions != 1:
        raise ValueError("unexpected DNS question count")
    name, offset = _dns_name(message, 12)
    qtype = struct.unpack_from(">H", message, offset)[0]
    offset += 4
    found = []
    for _ in range(min(answers, 64)):
        _owner, offset = _dns_name(message, offset)
        kind, _cls, _ttl, size = struct.unpack_from(">HHIH", message, offset)
        offset += 10
        data = message[offset:offset + size]
        if kind == 1 and size == 4:
            found.append(str(ipaddress.IPv4Address(data)))
        elif kind == 28 and size == 16:
            found.append(str(ipaddress.IPv6Address(data)))
        elif kind == 5:
            found.append(_dns_name(message, offset)[0])
        offset += size
    return {"id": ident, "response": bool(flags & 0x8000), "rcode": flags & 0x0F,
            "name": name.lower(), "type": _DNS_TYPES.get(qtype, str(qtype)), "answers": found}


def parse_client_hello(data):
    """Server name from a TLS ClientHello, "" when absent, None when not TLS."""
    if len(data) < 6 or data[0] != 0x16 or data[1] != 3 or data[5] != 1:
        return None
    # A handshake message may be split over several TLS records.
    body, offset = bytearray(), 0
    while offset + 5 <= len(data) and data[offset] == 0x16:
        size = struct.unpack_from(">H", data, offset + 3)[0]
        body += data[offset + 5:offset + 5 + size]
        offset += 5 + size
    try:
        pos = 4 + 2 + 32
        pos += 1 + body[pos]
        pos += 2 + struct.unpack_from(">H", body, pos)[0]
        pos += 1 + body[pos]
        end = pos + 2 + struct.unpack_from(">H", body, pos)[0]
        pos += 2
        while pos + 4 <= min(end, len(body)):
            kind, size = struct.unpack_from(">HH", body, pos)
            pos += 4
            if kind == 0 and size >= 5:
                length = struct.unpack_from(">H", body, pos + 3)[0]
                return _text(bytes(body[pos + 5:pos + 5 + length])).lower()
            pos += size
    except (IndexError, struct.error):
        pass
    return ""


def parse_http(client, server):
    match = _HTTP.match(client)
    if not match:
        return None
    headers = {}
    for line in client.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:60]:
        key, separator, value = line.partition(b":")
        if separator:
            headers.setdefault(_text(key).strip().lower(), _text(value).strip()[:300])
    result = {"method": _text(match.group(1)), "path": _text(match.group(2))[:300],
              "host": headers.get("host", ""), "user_agent": headers.get("user-agent", ""),
              "status": None, "content_type": "", "executable": False}
    head, separator, body = server.partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/1\.[01] (\d{3})", head)
    if status:
        result["status"] = int(status.group(1))
        kind = re.search(rb"\r\ncontent-type:\s*([^\r\n]{1,100})", head, re.I)
        result["content_type"] = _text(kind.group(1)) if kind else ""
        result["executable"] = bool(separator) and body.startswith(b"MZ")
    return result


def read_pcap(path):
    """Return {"flows": [...], "dns": [...], "stats": {...}} for one capture.

    Times are as stored. VirtualBox stores seconds since the VM was powered on,
    not the date.
    """
    stats = {"packets": 0, "bytes": 0, "malformed": 0, "truncated": False,
             "flows_dropped": 0, "first_ts": None, "last_ts": None}
    flows, dns, pending = {}, [], {}
    for ts, frame, original in _records(path, stats):
        if len(frame) < 14:
            continue                   # VirtualBox opens a capture with a 4-byte marker
        stats["packets"] += 1
        stats["bytes"] += original
        stats["first_ts"] = ts if stats["first_ts"] is None else stats["first_ts"]
        stats["last_ts"] = ts
        try:
            packet = _ip_packet(frame)
            if packet is None:
                continue
            src, dst, protocol, body = packet
            if protocol == 6:
                sport, dport, seq = struct.unpack_from(">HHI", body, 0)
                bits = body[13]
                syn, ack, rst = bits & 0x02, bits & 0x10, bits & 0x04
                data = body[(body[12] >> 4) * 4:]
            elif protocol == 17:
                sport, dport = struct.unpack_from(">HH", body, 0)
                syn = ack = rst = seq = 0
                data = body[8:]
            else:
                continue
        except (IndexError, struct.error, ValueError):
            stats["malformed"] += 1
            continue

        name = "tcp" if protocol == 6 else "udp"
        key, reverse = (name, src, sport, dst, dport), (name, dst, dport, src, sport)
        if syn and not ack and key in flows and flows[key]["_syn"] != seq:
            # Same ports, new sequence number: a new connection, not a resend.
            finished = flows.pop(key)
            flows[key + (finished["first_ts"],)] = finished
        if key in flows:
            flow, outbound = flows[key], True
        elif reverse in flows:
            flow, outbound = flows[reverse], False
        else:
            if len(flows) >= MAX_FLOWS:
                stats["flows_dropped"] += 1
                continue
            # A SYN-ACK first means the opening packet was missed: turn it round.
            # The same goes for a reply from a well-known port.
            outbound = not ((syn and ack) or (not syn and sport < 1024 <= dport))
            if not outbound:
                key = reverse
            flow = flows[key] = {
                "proto": name, "src": key[1], "sport": key[2], "dst": key[3], "dport": key[4],
                "first_ts": ts, "last_ts": ts, "packets_out": 0, "packets_in": 0,
                "bytes_out": 0, "bytes_in": 0, "established": name == "udp", "reset": False,
                "_syn": seq if syn and not ack else None,
                "_client": _Stream(CLIENT_BYTES), "_server": _Stream(SERVER_BYTES)}
        flow["last_ts"] = ts
        side = "out" if outbound else "in"
        flow["packets_" + side] += 1
        flow["bytes_" + side] += len(data)
        if name == "tcp":
            stream = flow["_client" if outbound else "_server"]
            if syn:
                stream.base = (seq + 1) & 0xFFFFFFFF
                flow["established"] = flow["established"] or bool(ack)
            else:
                stream.add(seq, data)
                flow["established"] = flow["established"] or bool(data)
            flow["reset"] = flow["reset"] or bool(rst)
        elif 53 in (sport, dport) and len(dns) < MAX_DNS:
            try:
                record = parse_dns(data)
            except (IndexError, struct.error, ValueError):
                stats["malformed"] += 1
                continue
            if record["response"]:
                question = pending.get((dst, dport, record["id"], record["name"], record["type"]))
                if question is not None:
                    question.update(answers=record["answers"], rcode=record["rcode"])
            else:
                question = {"ts": ts, "client": src, "sport": sport, "server": dst,
                            "name": record["name"], "type": record["type"],
                            "answers": [], "rcode": None}
                dns.append(question)
                pending[(src, sport, record["id"], record["name"], record["type"])] = question

    result = []
    for flow in flows.values():
        client, server = flow.pop("_client").data(), flow.pop("_server").data()
        flow.pop("_syn")
        flow["tls_sni"] = parse_client_hello(client)
        flow["http"] = parse_http(client, server)
        result.append(flow)
    result.sort(key=lambda item: item["first_ts"])
    return {"flows": result, "dns": dns, "stats": stats}
