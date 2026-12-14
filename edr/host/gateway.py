"""Host-side gateway: receives events/artifacts from the guest agent.

* verifies seq continuity and the hash chain, raising alerts (alerts.jsonl) on gaps/breaks
* detects a silent agent (no frame within heartbeat_timeout)
* writes evidence/<run_id>/events.jsonl and evidence/<run_id>/artifacts/*
* optionally publishes events and artifacts to Kafka
"""
import base64
import hashlib
import json
import logging
import socket
import ssl
import threading
import time
import uuid
from pathlib import Path

from ..events import GENESIS, verify_event
from ..protocol import recv_frame, send_frame

log = logging.getLogger("edr.gateway")
KAFKA_CHUNK = 512 * 1024


class _Run:
    def __init__(self, run_dir: Path):
        self.dir = run_dir
        (run_dir / "artifacts").mkdir(parents=True, exist_ok=True)
        self.events = open(run_dir / "events.jsonl", "a", encoding="utf-8")
        self.alerts = open(run_dir / "alerts.jsonl", "a", encoding="utf-8")
        self.last_seq = 0
        self.last_hash = GENESIS
        self.done = threading.Event()   # agent reported agent_stopped
        self.ready = threading.Event()  # every sensor has started
        self.lock = threading.Lock()


class Gateway:
    def __init__(self, cfg: dict, evidence_dir, run_id: str = None, run_dir=None):
        self.cfg = cfg
        self.evidence_dir = Path(evidence_dir)
        self.fixed_run_id = run_id
        self.fixed_run_dir = run_dir            # where that run goes, if not <evidence_dir>/<run_id>
        self.hb_timeout = float(cfg.get("heartbeat_timeout", 15))
        self.agent_connected = threading.Event()
        self.alert_count = 0
        self._runs = {}
        self._runs_lock = threading.Lock()
        self._stop_cmd = threading.Event()
        self._closing = threading.Event()
        self._replacing = False         # the orchestrator is installing newer sensors ...
        self._expecting = False         # ... and their first report has not arrived yet
        self._live = 0                  # sensor connections open right now
        self._server = None
        self._tls_ctx = None
        self._producer = None

    # ---- lifecycle ------------------------------------------------------------
    def start(self):
        self._init_kafka()
        tls = self.cfg.get("tls", {}) or {}
        if tls.get("enabled"):
            self._tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._tls_ctx.load_cert_chain(tls["cert_file"], tls["key_file"])
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.cfg.get("listen_host", "0.0.0.0"), int(self.cfg["port"])))
        srv.listen(8)
        srv.settimeout(1.0)
        self._server = srv
        threading.Thread(target=self._accept_loop, name="gw-accept", daemon=True).start()
        log.info("gateway listening on %s:%s", *srv.getsockname()[:2])

    def stop(self):
        self._closing.set()
        if self._server:
            self._server.close()
        if self._producer:
            self._producer.flush(5)
        with self._runs_lock:
            for r in self._runs.values():
                r.events.close()
                r.alerts.close()

    def request_stop(self):
        """Ask the agent (next ack) to finish: final diff, flush, agent_stopped."""
        self._stop_cmd.set()

    def replace_agent(self):
        """The running sensors are about to be replaced: start over with the next ones."""
        self._replacing = self._expecting = True
        self.agent_connected.clear()

    def agent_replaced(self, failed=False):
        """With ``failed``, sensors that never went away are used as they are."""
        self._replacing = False
        if failed and self._live:
            self._expecting = False
            self.agent_connected.set()

    def _new_process(self, run):
        """A sensor process that has not reported before counts its events from 1 again.

        They used to be taken for repeats of the first process's events and were
        thrown away, so a crash of the sensors ended the recording unnoticed.
        """
        with run.lock:
            if self._expecting:
                self._expecting = False
                run.events.seek(0)
                run.events.truncate()
            elif run.last_seq:
                self._alert_unlocked(run, "agent_restarted", {"after_seq": run.last_seq})
            run.last_seq, run.last_hash = 0, GENESIS
            run.ready.clear()

    def wait_for_agent(self, timeout) -> bool:
        return self.agent_connected.wait(timeout)

    def wait_agent_done(self, timeout) -> bool:
        return self._wait_for("done", timeout)

    def wait_sensors_ready(self, timeout) -> bool:
        """Wait until the guest can tell "before" from "after".

        The agent sends its first heartbeat once every sensor has started,
        which includes the file and registry baseline.
        """
        return self._wait_for("ready", timeout)

    def _wait_for(self, flag, timeout) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._runs_lock:
                if any(getattr(r, flag).is_set() for r in self._runs.values()):
                    return True
            time.sleep(0.5)
        return False

    # ---- internals --------------------------------------------------------------
    def _init_kafka(self):
        k = self.cfg.get("kafka", {}) or {}
        if k.get("enabled"):
            from confluent_kafka import Producer
            self._producer = Producer({"bootstrap.servers": k["bootstrap_servers"]})

    def _publish(self, topic_key, key, payload: bytes):
        if not self._producer:
            return
        try:
            self._producer.produce(self.cfg["kafka"][topic_key], key=key, value=payload)
            self._producer.poll(0)
        except Exception as e:
            log.warning("kafka publish failed: %s", e)

    def _get_run(self, run_id) -> _Run:
        with self._runs_lock:
            if run_id not in self._runs:
                fixed = self.fixed_run_dir if run_id == self.fixed_run_id else None
                self._runs[run_id] = _Run(Path(fixed or self.evidence_dir / run_id))
            return self._runs[run_id]

    def _alert(self, run: _Run, kind: str, detail: dict):
        self.alert_count += 1
        rec = {"ts": time.time(), "alert": kind, **detail}
        log.warning("ALERT %s %s", kind, detail)
        with run.lock:
            run.alerts.write(json.dumps(rec) + "\n")
            run.alerts.flush()

    def _accept_loop(self):
        while not self._closing.is_set():
            try:
                conn, addr = self._server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn, addr):
        run, counted = None, False
        try:
            if self._tls_ctx:
                conn = self._tls_ctx.wrap_socket(conn, server_side=True)
            conn.settimeout(10)
            hello = recv_frame(conn)
            if hello.get("kind") != "hello":
                return
            rid = self.fixed_run_id or hello.get("resume_run_id") or uuid.uuid4().hex
            if self._replacing and hello.get("resume_run_id"):
                return                  # the old sensors, about to be ended
            run = self._get_run(rid)
            if hello.get("resume_run_id"):
                self._expecting = False     # the replacement failed; the old ones go on
            else:
                self._new_process(run)
            send_frame(conn, {"run_id": rid, "ack": run.last_seq})
            self._live += 1
            counted = True
            self.agent_connected.set()
            log.info("agent %s connected from %s (run %s)", hello.get("agent_id"), addr[0], rid)
            conn.settimeout(self.hb_timeout)
            while not self._closing.is_set():
                frame = recv_frame(conn)
                kind = frame.get("kind")
                if kind == "events":
                    self._on_events(run, frame["events"])
                elif kind == "artifact":
                    self._on_artifact(run, frame)
                reply = {"ok": True, "ack": run.last_seq}
                if self._stop_cmd.is_set():
                    reply["cmd"] = "stop"
                send_frame(conn, reply)
        except socket.timeout:
            if run and not self._replacing:
                self._alert(run, "agent_silent", {"seconds": self.hb_timeout})
        except (ConnectionError, ValueError, OSError) as e:
            if run and not run.done.is_set() and not self._closing.is_set() \
                    and not self._replacing:
                self._alert(run, "agent_disconnected", {"error": str(e)})
        finally:
            if counted:
                self._live -= 1
            try:
                conn.close()
            except OSError:
                pass

    def _on_events(self, run: _Run, events):
        with run.lock:
            for ev in events:
                seq = ev.get("seq", 0)
                if seq <= run.last_seq:
                    continue  # duplicate from a resend
                if seq != run.last_seq + 1:
                    self._alert_unlocked(run, "seq_gap", {"expected": run.last_seq + 1, "got": seq})
                elif not verify_event(ev, run.last_hash):
                    self._alert_unlocked(run, "hash_chain_break", {"seq": seq})
                run.events.write(json.dumps(ev, separators=(",", ":")) + "\n")
                run.last_seq, run.last_hash = seq, ev.get("hash", "")
                if ev.get("type") == "heartbeat":
                    run.ready.set()
                if ev.get("type") == "agent_stopped":
                    run.done.set()
                self._publish("events_topic", ev.get("run_id", ""), json.dumps(ev).encode())
            run.events.flush()

    def _alert_unlocked(self, run, kind, detail):
        self.alert_count += 1
        log.warning("ALERT %s %s", kind, detail)
        run.alerts.write(json.dumps({"ts": time.time(), "alert": kind, **detail}) + "\n")
        run.alerts.flush()

    def _on_artifact(self, run: _Run, frame):
        name = Path(frame["name"]).name  # never trust paths from the guest
        dest = run.dir / "artifacts" / name
        part = dest.with_name(dest.name + ".part")
        with open(part, "wb" if frame["index"] == 0 else "ab") as f:
            f.write(base64.b64decode(frame["b64"]))
        if frame["index"] + 1 < frame["total"]:
            return
        digest = hashlib.sha256(part.read_bytes()).hexdigest()
        part.replace(dest)
        if digest != frame["sha256"]:
            self._alert(run, "artifact_hash_mismatch", {"name": name, "declared": frame["sha256"], "got": digest})
        else:
            log.info("artifact received: %s (%s)", name, digest[:12])
        self._publish_artifact(run, dest, frame, digest)

    def _publish_artifact(self, run, path: Path, frame, digest):
        if not self._producer:
            return
        data = path.read_bytes()
        total = max(1, -(-len(data) // KAFKA_CHUNK))
        for i in range(total):
            env = {"run_id": frame["run_id"], "name": path.name, "kind": frame.get("artifact_kind"),
                   "sha256": digest, "size": len(data), "index": i, "total": total,
                   "b64": base64.b64encode(data[i * KAFKA_CHUNK:(i + 1) * KAFKA_CHUNK]).decode()}
            # NOTE: adapt this envelope to what your analysis-artifacts consumer expects
            self._publish("artifacts_topic", frame["run_id"], json.dumps(env).encode())
