"""Length-prefixed JSON framing shared by the agent (guest) and the gateway (host)."""
import json
import struct

MAX_FRAME = 32 * 1024 * 1024


def send_frame(sock, obj) -> None:
    payload = json.dumps(obj, separators=(",", ":"), default=str).encode("utf-8")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock):
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > MAX_FRAME:
        raise ValueError(f"frame too large: {length}")
    return json.loads(_recv_exact(sock, length))
