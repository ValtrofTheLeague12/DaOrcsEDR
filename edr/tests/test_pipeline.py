"""Loopback test of the portable parts: hash chain -> shipper -> gateway (no Windows/VM needed).

    python tests/test_pipeline.py
"""
import json
import socket
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.config import load_config                      # noqa: E402
from edr.events import EventChain, GENESIS, verify_event  # noqa: E402
from edr.host.gateway import Gateway                    # noqa: E402
from edr.protocol import recv_frame, send_frame         # noqa: E402
from edr.shipper import Shipper, sha256_file            # noqa: E402


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    cfg = load_config(str(Path(__file__).resolve().parents[1] / "config.yaml"))
    gw_cfg = dict(cfg["gateway"], connect_host="127.0.0.1", listen_host="127.0.0.1",
                  port=free_port(), heartbeat_timeout=2)
    tmp = Path(tempfile.mkdtemp())
    gw = Gateway(gw_cfg, tmp / "evidence", run_id="testrun")
    gw.start()

    # 1) normal flow: 300 events + one file artifact
    sh = Shipper(gw_cfg, cfg["agent"], "test-agent")
    assert sh.start() == "testrun"
    chain = EventChain("testrun", sh.send_event)
    for i in range(300):
        chain.emit("test", "tick", {"i": i}, pid=i)
    art = tmp / "dropped.bin"
    art.write_bytes(b"MZ" + bytes(range(256)) * 2000)
    sh.send_file(art, "dropped_file")
    chain.emit("agent", "agent_stopped", {})
    sh.close(10)
    time.sleep(0.5)

    run_dir = tmp / "evidence" / "testrun"
    lines = [json.loads(x) for x in (run_dir / "events.jsonl").read_text().splitlines()]
    assert len(lines) == 301, len(lines)
    prev = GENESIS
    for ev in lines:
        assert verify_event(ev, prev), ev["seq"]
        prev = ev["hash"]
    got = run_dir / "artifacts" / "dropped.bin"
    assert sha256_file(got)[0] == sha256_file(art)[0]
    assert gw.alert_count == 0, gw.alert_count
    print("OK  chain verified for 301 events, artifact hash matches, no alerts")

    # 2) tamper test: a gap and a modified event must raise alerts
    s = socket.create_connection(("127.0.0.1", gw_cfg["port"]))
    send_frame(s, {"kind": "hello", "agent_id": "evil", "resume_run_id": "testrun"})
    recv_frame(s)
    c2 = EventChain("testrun")
    evs = [c2.emit("t", "x", {}) for _ in range(3)]
    evs[0]["seq"] = 400                                   # jump ahead -> seq_gap
    send_frame(s, {"kind": "events", "events": [evs[0]]})
    recv_frame(s)
    before = gw.alert_count
    bad = dict(evs[1], seq=401, data={"tampered": True})  # content changed -> hash break
    send_frame(s, {"kind": "events", "events": [bad]})
    recv_frame(s)
    assert gw.alert_count > before
    assert (run_dir / "alerts.jsonl").read_text().count("seq_gap") >= 1
    print("OK  gap and tampered event raised alerts")

    # 3) silence detection: stay connected without sending anything
    time.sleep(3)
    assert "agent_silent" in (run_dir / "alerts.jsonl").read_text()
    print("OK  silent agent detected")
    s.close()
    gw.stop()


if __name__ == "__main__":
    main()
