"""The agent's window: what it shows for each file, and who may read it."""
import json
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "agent"))
import endpoint_agent as agent  # noqa: E402
import window  # noqa: E402

A, B, C, D, E = ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64)


@pytest.fixture
def desk(tmp_path):
    state = agent.SampleState(tmp_path / "state.sqlite3")
    log = tmp_path / "detections.log"

    def detected(event, path, sha256, **more):
        with open(log, "a", encoding="utf-8") as stream:
            stream.write(json.dumps({"detected_at": "2026-12-14T10:00:00+00:00", "event": event, "file_size": 5,
                                     "file_path": str(path), "sha256": sha256, **more}) + "\n")

    def decide(sha256, verdict):
        state.store_verdict({"sha256": sha256, "verdict": verdict, "decided_at": time.time(),
                             "reason": "because", "run_id": "r"})

    def shown():
        found = window.files(tmp_path / "state.sqlite3", log)
        return found, {item["name"]: item for item in found["files"]}
    return state, detected, decide, shown, tmp_path


def test_each_file_has_the_state_that_is_true_now(desk):
    state, detected, decide, shown, folder = desk
    here = folder / "still_here.exe"
    here.write_bytes(b"x")
    for name, sha256 in (("wait.exe", A), ("held.exe", B), ("safe.exe", C), (here.name, D)):
        detected("sample_detected", folder / name, sha256)
        state.mark_sent(sha256, folder / name, 5, 1)
    detected("download_alert", folder / "odd.iso", E, risk_score=45, origin={"url": "http://x.example/odd.iso"},
             reasons=[{"rule": "r", "points": 45, "detail": "A disk image"}])
    state.record_quarantine(folder / "q", B, folder / "held.exe")
    decide(C, "benign")
    decide(D, "malicious")
    found, files = shown()
    assert {n: (f["group"], f["status"]) for n, f in files.items()} == {
        "wait.exe": ("waiting", "Being checked"),
        "held.exe": ("waiting", "On hold until it is checked"),
        "safe.exe": ("safe", "Safe"),
        "still_here.exe": ("blocked", "Blocked, but still on this PC"),
        "odd.iso": ("noted", "Suspicious, not sent")}
    assert found["counts"] == {"waiting": 2, "safe": 1, "blocked": 1, "noted": 1}
    assert files["odd.iso"]["score"] == 45 and files["odd.iso"]["reasons"] == ["A disk image"]
    assert files["odd.iso"]["origin"] == "http://x.example/odd.iso"
    assert [s["what"] for s in files["safe.exe"]["steps"]] == ["Found", "Sent for checking", "Found safe"]
    unsent = folder / "unsent.exe"
    unsent.write_bytes(b"x")
    detected("sample_detected", unsent, "f" * 64)
    assert shown()[1]["unsent.exe"]["status"] == "Waiting to be sent"
    unsent.unlink()
    assert shown()[1]["unsent.exe"]["status"] == "Not checked, no longer here"
    decide(B, "malicious")
    assert shown()[1]["held.exe"]["status"] == "Blocked"


def test_rotated_and_damaged_logs_are_read(desk):
    _state, detected, _decide, shown, folder = desk
    detected("sample_detected", folder / "old.exe", A)
    (folder / "detections.log").rename(folder / "detections.log.1")
    (folder / "detections.log").write_text('{"broken\n[1]\n', encoding="utf-8")
    detected("program_alert", folder / "x", B, description="Known malicious program", action="ended",
             process={"name": "bad.exe", "pid": 4, "path": "C:\\bad.exe", "command": "bad.exe"})
    found, files = shown()
    assert list(files) == ["old.exe"]
    assert found["programs"][0]["name"] == "bad.exe" and found["programs"][0]["ended"] is True


def test_nothing_yet(tmp_path):
    found = window.files(tmp_path / "none.sqlite3", tmp_path / "none.log")
    assert found["files"] == [] and found["total"] == 0
    assert not (tmp_path / "none.sqlite3").exists()


def test_only_this_pc_reads_it(tmp_path):
    client = window.build_app(lambda: {"host": "PC"}, tmp_path / "s", tmp_path / "d", 8788).test_client()
    good = {"base_url": "http://127.0.0.1:8788"}
    page = client.get("/", **good)
    assert page.status_code == 200 and "default-src 'none'" in page.headers["Content-Security-Policy"]
    assert client.get("/data", **good).get_json()["pc"] == {"host": "PC"}
    # A website that points its own name at 127.0.0.1, and another PC.
    assert client.get("/data", base_url="http://evil.example:8788").status_code == 403
    assert client.get("/data", environ_base={"REMOTE_ADDR": "192.168.56.1"}, **good).status_code == 403
    assert client.post("/data", **good).status_code == 405


def test_the_agent_fills_this_pc(tmp_path):
    config = json.loads((REPO / "agent" / "agent.example.json").read_text(encoding="utf-8"))
    config["watch_dirs"], config["downloads"]["enabled"] = [str(tmp_path)], False
    config["quarantine"]["dir"] = str(tmp_path / "q")
    made = agent.EndpointAgent(config, None, tmp_path / "state.sqlite3",
                               health=agent.AgentHealth(config, tmp_path / "agent.json"))
    pc = made.for_window()
    assert pc["version"] == agent.VERSION and pc["broker"] == config["kafka"]["bootstrap_servers"]
    assert pc["connected"] is None and pc["isolated"] is False and pc["folders"] == [str(tmp_path)]
    json.dumps(pc)


@pytest.mark.parametrize("bad", [{"port": 0}, {"port": True}, {"enabled": "yes"}, "on"])
def test_bad_settings_are_refused(tmp_path, bad):
    config = json.loads((REPO / "agent" / "agent.example.json").read_text(encoding="utf-8"))
    config["window"] = bad
    (tmp_path / "agent.json").write_text(json.dumps(config), encoding="utf-8")
    with pytest.raises(ValueError, match="window"):
        agent.load_config(tmp_path / "agent.json")


def test_versions_agree():
    for name in ("DaOrcsAgent.iss", "README-AGENT.md", "TERMS-OF-SERVICE.txt"):
        assert agent.VERSION in (REPO / "agent" / name).read_text(encoding="utf-8")[:400]
