"""The hash blocklist (edr/host/blocklist.py) and files run by the autopilot."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from edr.host import autopilot, blocklist, records, status, verdicts  # noqa: E402

A, B = "a" * 64, "b" * 64


@pytest.fixture
def lab(tmp_path, monkeypatch):
    class Lab:
        inbox, sent = tmp_path / "inbox", []
        cfg = {"run": {"evidence_dir": str(tmp_path / "evidence")}, "auto": {},
               "verdicts": {"enabled": True, "private_key": tmp_path / "key.pem", "topic": "v"},
               "intake": {"inbox_dir": str(tmp_path / "inbox"), "kafka": {"bootstrap_servers": "x"}}}
    Lab.inbox.mkdir()
    verdicts.ensure_key(Lab.cfg["verdicts"]["private_key"])
    monkeypatch.setattr(verdicts, "send_many", lambda _cfg, _topic, messages: Lab.sent.append(len(messages)))
    return Lab


def test_pasted_lists_are_understood():
    found, bad = blocklist.parse(f"""# feed of today
{A.upper()}  Emotet loader
"{B}",LockBit, 2026
{A} again
d41d8cd98f00b204e9800998ecf8427e old md5
""")
    assert found == {A: "Emotet loader", B: "LockBit, 2026"}
    assert bad == ["d41d8cd98f00b204e9800998ecf8427e old md5"]


def test_add_sends_one_batch_and_records_every_answer(lab):
    result = blocklist.add(lab.cfg, lab.inbox, {A: "Emotet", B: ""})
    assert result["added"] == [A, B] and lab.sent == [2]
    assert blocklist.add(lab.cfg, lab.inbox, {A: "x"})["already"] == [A] and lab.sent == [2]
    entry = blocklist.entries(lab.inbox)[A]
    records.verdict_result(lab.inbox, {"agent_id": "1" * 32, "host": "PC-1", "sha256": A,
                                       "verdict": "malicious", "outcome": "quarantined",
                                       "decided_at": entry["decided_at"]})
    entry = blocklist.entries(lab.inbox)[A]
    assert entry["note"] == "Emotet" and entry["endpoints"]["1" * 32]["outcome"] == "quarantined"
    blocklist.remove(lab.cfg, lab.inbox, A)
    assert set(blocklist.entries(lab.inbox)) == {B} and lab.sent == [2, 1]


def test_files_that_every_pc_needs_are_refused(lab, monkeypatch):
    lab.cfg["auto"]["trusted_publishers"] = ["Contoso"]
    seen = {A: {"intel": {"answers": [{"id": "circl_hashlookup", "verdict": "benign"}]}, "signature": {}},
            B: {"intel": {}, "signature": {"valid": True, "signer": "contoso"}}}
    monkeypatch.setattr(status, "evidence", lambda _runs, sha: seen[sha])
    result = blocklist.add(lab.cfg, lab.inbox, {A: "", B: "", blocklist.EMPTY_FILE: ""})
    assert result["added"] == [] and set(result["refused"]) == {A, B, blocklist.EMPTY_FILE}
    assert lab.sent == [] and blocklist.entries(lab.inbox) == {}


def test_nothing_is_listed_when_kafka_is_away(lab, monkeypatch):
    def away(*_):
        raise OSError("NOT sent")
    monkeypatch.setattr(verdicts, "send_many", away)
    with pytest.raises(OSError):
        blocklist.add(lab.cfg, lab.inbox, {A: ""})
    assert blocklist.entries(lab.inbox) == {}


@pytest.mark.parametrize("on, vm_running, free, expected", [
    (True, False, 9000, 1), (False, False, 9000, 0), (True, True, 9000, 0), (True, False, 900, 0)])
def test_the_sandbox_runs_alone_only_when_it_is_free(lab, monkeypatch, on, vm_running, free, expected):
    lab.cfg["auto"]["sandbox"] = on
    monkeypatch.setattr(autopilot, "get_vm_profile", lambda _cfg: {})
    monkeypatch.setattr(autopilot, "free_memory_mb", lambda: free)
    monkeypatch.setattr(autopilot, "get_backend",
                        lambda _p: type("Vm", (), {"is_running": lambda _s: vm_running})())
    for sha, name, data in ((A, "run.bat", b"echo"), (B, "photo.png", b"\x89PNG")):
        (lab.inbox / f"{sha}.bin").write_bytes(data)
        records.atomic_json(lab.inbox / f"{sha}.json", {
            "sha256": sha, "file_name": name, "status": "pending", "last_review_run": "x"})
    runs = []
    pilot = autopilot.Autopilot(lab.cfg, None, None, lambda *args: runs.append(args[3]))
    assert pilot.sandbox_step() is bool(expected)
    pilot.sandbox_step()                                # never twice, and never a picture
    assert runs == [A] * expected
