"""Event envelope + tamper-evident hash chain.

Every event carries the hash of the previous one, so the gateway can detect
deleted, reordered or modified events (and a missing seq means a gap).
"""
import datetime
import hashlib
import json
import threading
import time

GENESIS = "0" * 64


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_hash(prev_hash: str, body: dict) -> str:
    return hashlib.sha256(prev_hash.encode("ascii") + _canonical(body)).hexdigest()


def verify_event(ev: dict, expected_prev: str) -> bool:
    if ev.get("prev_hash") != expected_prev:
        return False
    body = {k: v for k, v in ev.items() if k != "hash"}
    return compute_hash(expected_prev, body) == ev.get("hash")


class EventChain:
    """Builds events and hands them to `sink` in seq order (sink is called under the lock)."""

    def __init__(self, run_id: str, sink=None):
        self.run_id = run_id
        self._sink = sink
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS

    def emit(self, sensor: str, etype: str, data=None, pid=None) -> dict:
        # round-trip through JSON so the hashed form equals the transported form
        data = json.loads(json.dumps(data or {}, default=str))
        with self._lock:
            self._seq += 1
            ev = {
                "seq": self._seq,
                "ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "qpc": time.perf_counter_ns(),
                "run_id": self.run_id,
                "sensor": sensor,
                "type": etype,
                "pid": pid,
                "data": data,
                "prev_hash": self._prev,
            }
            ev["hash"] = compute_hash(self._prev, ev)
            self._prev = ev["hash"]
            if self._sink:
                self._sink(ev)
        return ev
