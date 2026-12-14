"""The receiver: what it does by itself, and what the endpoints report back."""
from __future__ import annotations

import hashlib
import json
import sys
import threading
from pathlib import Path

import pytest

pytest.importorskip("yaml")
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.config import ConfigError  # noqa: E402
from edr.host import autopilot, bridge, commands, records, status, verdicts  # noqa: E402

A, B = "a" * 32, "b" * 32


@pytest.fixture
def inbox(tmp_path):
    return tmp_path / "inbox"


def deliver(inbox, data=b"MZ one", host="PC-1", agent=A, name="tool.exe"):
    sha = hashlib.sha256(data).hexdigest()
    assembler = bridge.SampleAssembler(inbox)

    def send(event, **extra):
        return bridge.handle_message(assembler, sha.encode(), json.dumps(
            {"event": event, "sha256": sha, **extra}).encode())
    send("sample_start", file_name=name, file_size=len(data), chunk_total=1, host=host,
         agent_id=agent, username="u")
    send("sample_chunk", chunk_num=0, chunk_total=1, chunk_data=data.hex())
    return sha, send("sample_complete", chunk_total=1)


def tell(inbox, **message):
    bridge.handle_message(bridge.SampleAssembler(inbox), None, json.dumps(message).encode())


def record(inbox, sha):
    return json.loads(status.record_path(inbox, sha).read_text(encoding="utf-8"))


def settings(inbox, **auto):
    return {"intake": {"inbox_dir": str(inbox)}, "static_analysis": {"enabled": True},
            "verdicts": {"enabled": True}, "active_vm": "v",
            "vms": {"v": {"backend": "virtualbox", "name": "x", "clean_snapshot": "s",
                          "guest_user": "u"}},
            "auto": {"static_analysis": True, "release_trusted": False,
                     "trusted_publishers": [], **auto}}


# --- every PC ---------------------------------------------------------------

def test_every_pc_is_recorded_once(inbox):
    sha, path = deliver(inbox)
    assert path
    for _ in range(2):                          # an upload repeated after an outage
        assert deliver(inbox, host="PC-2", agent=B)[1] is None
    deliver(inbox)
    assert [m["host"] for m in records.machines(record(inbox, sha))] == ["PC-1", "PC-2"]


def test_second_pc_during_the_first_upload(inbox):
    data = b"MZ two"
    sha = hashlib.sha256(data).hexdigest()
    assembler = bridge.SampleAssembler(inbox)
    for host in ("PC-1", "PC-2"):
        assembler.handle({"event": "sample_start", "sha256": sha, "file_name": "a.exe",
                          "file_size": len(data), "chunk_total": 1, "host": host})
    assembler.handle({"event": "sample_chunk", "sha256": sha, "chunk_num": 0, "chunk_total": 1,
                      "chunk_data": data.hex()})
    assembler.handle({"event": "sample_complete", "sha256": sha, "chunk_total": 1})
    assert [m["host"] for m in records.machines(record(inbox, sha))] == ["PC-1", "PC-2"]


def test_agent_update_does_not_duplicate_a_pc():
    seen = records.machines({"host": "PC", "sightings": [{"host": "PC", "agent_id": A}]})
    assert len(seen) == 1 and seen[0]["agent_id"] == A


# --- reports from the agents ------------------------------------------------

def test_outcome_reaches_the_record(inbox):
    sha, _ = deliver(inbox)
    tell(inbox, event="verdict_result", sha256=sha, agent_id=A, host="PC-1",
         verdict="malicious", outcome="quarantined", decided_at=5.0)
    entry = record(inbox, sha)["endpoints"][A]
    assert (entry["outcome"], entry["decided_at"]) == ("quarantined", 5.0)
    assert records.agents(inbox)[A]["host"] == "PC-1"


@pytest.mark.parametrize("bad", [
    {"event": "verdict_result", "agent_id": A, "verdict": "malicious", "outcome": "owned"},
    {"event": "agent_status", "agent_id": "../../x"},
    {"event": "agent_status"},
    {"event": "endpoint_alert", "agent_id": 7},
])
def test_bad_reports_are_skipped(inbox, bad):
    tell(inbox, **bad)
    assert records.agents(inbox) == {} and records.alerts(inbox) == []


def test_alerts_are_bounded_and_cleaned(inbox, monkeypatch):
    monkeypatch.setattr(records, "MAX_ALERTS", 3)
    for number in range(5):
        for _ in range(2):                      # Kafka delivers at least once
            tell(inbox, event="endpoint_alert", agent_id=A, host="PC", id=str(number), rule="r",
                 process={"pid": 10, "command": "x\n" + "y" * 5000, "sha256": "nope"})
    found = records.alerts(inbox)
    assert [a["id"] for a in found] == ["2", "3", "4"]
    assert len(found[0]["process"]["command"]) == 1000 and "\n" not in found[0]["process"]["command"]
    assert found[0]["process"]["sha256"] is None
    records.dismiss_alert(inbox, "3")
    assert [a["id"] for a in records.alerts(inbox)] == ["2", "4"]


def test_a_verdict_sent_during_an_analysis_survives(inbox, monkeypatch, tmp_path):
    sha, _ = deliver(inbox)
    evidence = tmp_path / "run"
    evidence.mkdir()
    (evidence / "run.json").write_text('{"status": "awaiting_approval"}', encoding="utf-8")

    def slow_run(*_args, **_kw):
        records.update(inbox, sha, lambda r: r.update(verdict={"verdict": "malicious"}))
        return evidence
    monkeypatch.setattr(bridge.orchestrator, "run_detonation", slow_run)
    bridge.process_sample({"static_analysis": {"enabled": False}}, {}, inbox, sha, ask=False)
    now = record(inbox, sha)
    assert now["verdict"] == {"verdict": "malicious"} and now["last_review_run"] == str(evidence)


def test_updates_do_not_lose_each_other(inbox):
    sha, _ = deliver(inbox)

    def add(n):
        for i in range(10):
            records.update(inbox, sha, lambda r: r.setdefault("n", []).append((n, i)))
    threads = [threading.Thread(target=add, args=(n,)) for n in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(record(inbox, sha)["n"]) == 40


# --- the automatic part -----------------------------------------------------

SIGNED = {"status": "complete", "verdict": "benign",
          "signature": {"valid": True, "signer": "Mozilla Corporation"}}
TRUST = {"release_trusted": True, "trusted_publishers": ["mozilla corporation"]}


@pytest.mark.parametrize("auto, static, released", [
    (TRUST, SIGNED, True),
    (TRUST, {**SIGNED, "verdict": "not_applicable"}, True),
    (TRUST, {**SIGNED, "verdict": "malicious"}, False),
    (TRUST, {**SIGNED, "status": "error"}, False),
    (TRUST, {**SIGNED, "signature": {"valid": False, "signer": "Mozilla Corporation"}}, False),
    (TRUST, {**SIGNED, "signature": {"valid": True, "signer": "Mozilla Corporation Ltd"}}, False),
    (TRUST, {**SIGNED, "signature": None}, False),
    ({**TRUST, "trusted_publishers": [""]}, {**SIGNED, "signature": {"valid": True, "signer": ""}}, False),
    ({**TRUST, "release_trusted": False}, SIGNED, False),
])
def test_only_a_trusted_signature_releases(inbox, auto, static, released):
    sha, _ = deliver(inbox)
    sent = []
    pilot = autopilot.Autopilot(settings(inbox, **auto), lambda *_: static,
                                lambda _c, _i, *args: sent.append(args))
    assert pilot.step() is True
    assert pilot.step() is False                # never twice
    assert bool(sent) is released
    if released:
        assert sent[0][:2] == (sha, "benign") and "Mozilla" in sent[0][2]


def test_autopilot_leaves_decided_and_seen_files_alone(inbox):
    for number, change in enumerate(({"verdict": {"verdict": "benign"}}, {"last_review_run": "x"},
                                     {"status": "processed"})):
        sha, _ = deliver(inbox, b"MZ%d" % number)
        records.update(inbox, sha, lambda r: r.update(change))
    pilot = autopilot.Autopilot(settings(inbox), lambda *_: pytest.fail("analysed"), None)
    assert pilot.step() is False


def test_a_file_that_breaks_the_analysis_is_not_tried_forever(inbox):
    sha, _ = deliver(inbox)

    def broken(*_):
        raise RuntimeError("bad file")
    pilot = autopilot.Autopilot(settings(inbox), broken, None)
    assert pilot.step() is True and pilot.step() is False
    assert record(inbox, sha)["auto"]["state"] == "failed"
    # Closed in the middle: one more try, then never again.
    for expected in (True, False):
        records.update(inbox, sha, lambda r: r.update(auto={"state": "running"}))
        pilot._recover()
        assert (pilot.next(settings(inbox)) is not None) is expected


def test_switched_off(inbox):
    deliver(inbox)
    assert autopilot.Autopilot(settings(inbox, static_analysis=False), None, None).step() is False


# --- commands ---------------------------------------------------------------

def test_command_rules(inbox, tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    path = tmp_path / "key.pem"
    verdicts.ensure_key(path)
    cfg = {"commands": {"enabled": True, "topic": "c"},
           "verdicts": {"enabled": True, "private_key": str(path)}}
    monkeypatch.setattr(commands.verdicts, "send", lambda *_a: None)
    with pytest.raises(ValueError):             # an agent nobody has heard of
        commands.send(cfg, inbox, A, "isolate")
    tell(inbox, event="agent_status", agent_id=A, host="PC-1", isolated=False)
    for pid, started in ((4, 1.0), (None, 1.0), (50, None)):
        with pytest.raises(ValueError):
            commands.send(cfg, inbox, A, "kill", pid, started)
    sent = commands.send(cfg, inbox, A, "kill", 50, 1.0)
    assert records.commands(inbox)[0]["state"] == "sent"
    tell(inbox, event="command_result", agent_id=B, id=sent["id"], ok=True)     # not its command
    assert records.commands(inbox)[0]["state"] == "sent"
    tell(inbox, event="command_result", agent_id=A, id=sent["id"], ok=True, detail="ended")
    assert records.commands(inbox)[0]["state"] == "done"

    def offline(*_a):
        raise OSError("NOT sent")
    monkeypatch.setattr(commands.verdicts, "send", offline)
    with pytest.raises(OSError):
        commands.send(cfg, inbox, A, "isolate")
    assert len(records.commands(inbox)) == 1
    cfg["commands"]["enabled"] = False
    with pytest.raises(ConfigError):
        commands.send(cfg, inbox, A, "isolate")
