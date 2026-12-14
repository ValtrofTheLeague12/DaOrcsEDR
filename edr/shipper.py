"""Guest-side shipper: sends events and artifacts to the gateway (TCP, optional TLS).

At-least-once delivery: items stay queued until the gateway acknowledges them, and are
re-sent after a reconnect (the gateway drops duplicates by seq). If the buffer fills up
events are dropped and counted; the resulting seq gap is visible on the server.
"""
import base64
import hashlib
import logging
import platform
import socket
import ssl
import threading
import time
from collections import deque
from pathlib import Path

from . import __version__
from .protocol import recv_frame, send_frame

log = logging.getLogger("edr.shipper")
CHUNK = 256 * 1024


def sha256_file(path):
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
            size += len(block)
    return h.hexdigest(), size


class Shipper:
    def __init__(self, gw_cfg, agent_cfg, agent_id):
        self.host = gw_cfg["connect_host"]
        self.port = int(gw_cfg["port"])
        self.tls = gw_cfg.get("tls", {}) or {}
        self.agent_id = agent_id
        self.batch_size = int(agent_cfg.get("batch_size", 200))
        self.flush_interval = float(agent_cfg.get("flush_interval", 0.5))
        self.max_buffered = int(agent_cfg.get("max_buffered_events", 200000))
        self.run_id = None
        self.dropped = 0
        self.stop_requested = threading.Event()   # set when the gateway sends cmd=stop
        self._pending = deque()
        self._cv = threading.Condition()
        self._sock = None
        self._closing = False
        self._deadline = None
        self._thread = threading.Thread(target=self._run, name="shipper", daemon=True)

    # ---- connection -------------------------------------------------------
    def _connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=5)
        if self.tls.get("enabled"):
            ctx = ssl.create_default_context(cafile=self.tls.get("ca_file") or None)
            sock = ctx.wrap_socket(sock, server_hostname=self.tls.get("server_name") or self.host)
        sock.settimeout(15)
        send_frame(sock, {"kind": "hello", "agent_id": self.agent_id, "hostname": platform.node(),
                          "version": __version__, "resume_run_id": self.run_id})
        self.run_id = recv_frame(sock)["run_id"]
        return sock

    def _drop_socket(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def start(self, retry_delay=3) -> str:
        """Block until the gateway answers; returns the run_id assigned by the gateway."""
        while self._sock is None:
            try:
                self._sock = self._connect()
            except Exception as e:
                log.warning("gateway %s:%s unreachable (%s), retrying", self.host, self.port, e)
                time.sleep(retry_delay)
        self._thread.start()
        return self.run_id

    # ---- producers ----------------------------------------------------------
    def send_event(self, ev: dict) -> None:
        with self._cv:
            if len(self._pending) >= self.max_buffered:
                self.dropped += 1
                return
            self._pending.append(("event", ev))
            self._cv.notify()

    def send_file(self, path, kind="artifact", name=None):
        """Queue a file for upload. Returns its metadata (sha256/size) or None if unreadable."""
        path = Path(path)
        try:
            sha, size = sha256_file(path)
        except OSError as e:
            log.warning("cannot read %s: %s", path, e)
            return None
        meta = {"path": str(path), "name": name or path.name, "sha256": sha, "size": size, "kind": kind}
        with self._cv:
            self._pending.append(("file", meta))
            self._cv.notify()
        return meta

    # ---- sender thread ----------------------------------------------------------
    def _take_locked(self):
        first = self._pending[0]
        if first[0] == "file":
            return [first]
        items = []
        for it in self._pending:
            if it[0] != "event" or len(items) >= self.batch_size:
                break
            items.append(it)
        return items

    def _run(self):
        while True:
            with self._cv:
                if self._closing and (not self._pending or time.monotonic() > self._deadline):
                    break
                if not self._pending:
                    self._cv.wait(self.flush_interval)
                if not self._pending:
                    continue
                items = self._take_locked()
            if self._sock is None:
                try:
                    self._sock = self._connect()
                except Exception:
                    time.sleep(2)
                    continue
            try:
                self._deliver(items)
            except Exception as e:
                log.warning("send failed (%s); will reconnect and resend", e)
                self._drop_socket()
                continue
            with self._cv:
                for _ in items:
                    self._pending.popleft()

    def _deliver(self, items):
        if items[0][0] == "file":
            self._deliver_file(items[0][1])
            return
        send_frame(self._sock, {"kind": "events", "run_id": self.run_id,
                                "events": [ev for _, ev in items]})
        self._handle_reply(recv_frame(self._sock))

    def _deliver_file(self, meta):
        try:
            f = open(meta["path"], "rb")
        except OSError as e:
            log.warning("artifact vanished before upload: %s (%s)", meta["path"], e)
            return
        total = max(1, -(-meta["size"] // CHUNK))
        with f:
            for index in range(total):
                send_frame(self._sock, {
                    "kind": "artifact", "run_id": self.run_id, "name": meta["name"],
                    "artifact_kind": meta["kind"], "sha256": meta["sha256"], "size": meta["size"],
                    "index": index, "total": total,
                    "b64": base64.b64encode(f.read(CHUNK)).decode("ascii"),
                })
                self._handle_reply(recv_frame(self._sock))

    def _handle_reply(self, reply):
        if reply.get("cmd") == "stop":
            self.stop_requested.set()

    def close(self, timeout=30):
        """Flush what is queued (up to `timeout` seconds) and disconnect."""
        with self._cv:
            self._closing = True
            self._deadline = time.monotonic() + timeout
            self._cv.notify_all()
        if self._thread.is_alive():
            self._thread.join(timeout + 5)
        self._drop_socket()
