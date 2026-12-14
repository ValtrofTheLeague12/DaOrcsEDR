"""EDR verdicts: signing, receiving, releasing and blocking on the endpoint."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "agent"), str(REPO / "unit" / "python")]

import endpoint_agent  # noqa: E402
import verdicts  # noqa: E402
from edr.host import verdicts as edr  # noqa: E402
from test_endpoint_agent import FakeProducer, _pe_bytes  # noqa: E402


@pytest.fixture
def key(tmp_path):
    path = tmp_path / "keys" / "signing.pem"
    public = edr.ensure_key(path)
    return edr.load_key(path), verdicts.load_public_key(public)


@pytest.fixture
def lab(tmp_path, monkeypatch, key):
    """An agent watching one folder, plus a function that sends it a verdict."""
    monkeypatch.setattr(endpoint_agent, "notify_user", lambda *_a: True)
    # The service runs as SYSTEM and can read its quarantine. The tests do not.
    monkeypatch.setattr(endpoint_agent, "_restrict_acl", lambda _path: True)
    messages = []
    monkeypatch.setattr(endpoint_agent.Notifier, "add",
                        lambda _self, message: messages.append(message))
    watched = tmp_path / "Downloads"
    watched.mkdir()

    class Lab:
        folder, quarantine, told = watched, tmp_path / "quarantine", messages
        producer = FakeProducer()
        clock = 1000.0

        def build(self, **quarantine):
            config = {
                "kafka": {"bootstrap_servers": "x", "topic": "t"},
                "watch_dirs": [str(watched)], "stable_seconds": 0,
                "downloads": {"enabled": False},
                "blocklist": {"paths": [str(tmp_path / "Users")]},
                "quarantine": {"enabled": True, "path": str(self.quarantine), **quarantine},
            }
            self.agent = endpoint_agent.EndpointAgent(
                config, self.producer, tmp_path / "state.sqlite3")
            self.agent.quarantine_dir = self.quarantine
            return self

        def send(self, sha256, verdict, at=None):
            self.clock += 1
            raw = edr.sign(key[0], sha256, verdict, "test", decided_at=at or self.clock)
            return self.agent.receive_verdict(verdicts.verify(raw, key[1]))

        def drop(self, name="tool.exe", payload=b"sample"):
            path = watched / name
            path.write_bytes(_pe_bytes(payload))
            return path, self.agent._sha256(path)

        def uploads(self):
            return sum(m[2]["event"] == "sample_start" for m in self.producer.messages)

        def blocked(self):
            return sorted(self.quarantine.glob("*.quarantined"))

    lab = Lab().build()
    yield lab
    lab.agent.close()


def test_release_puts_the_same_file_back_and_leaves_it_alone(lab):
    path, sha = lab.drop()
    original = path.read_bytes()
    lab.agent.scan_once()
    assert not path.exists() and len(lab.blocked()) == 1

    assert lab.send(sha, "benign")
    lab.agent.scan_once()
    assert path.read_bytes() == original and not lab.blocked()
    for _ in range(2):
        lab.agent.scan_once()
    assert path.exists() and lab.uploads() == 1
    # A second download of a cleared file is not touched either.
    again, _ = lab.drop("again.exe")
    lab.agent.scan_once()
    assert again.exists() and lab.uploads() == 1


def test_malicious_blocks_files_that_were_left_in_place(lab):
    lab.agent.quarantine_min_score = 101
    path, sha = lab.drop()
    lab.agent.scan_once()
    assert path.exists()
    lab.send(sha, "malicious")
    lab.agent.scan_once()
    assert not path.exists() and len(lab.blocked()) == 1


def test_malicious_blocks_on_sight_without_upload(lab):
    path, sha = lab.drop()
    lab.send(sha, "malicious")
    lab.agent.scan_once()
    assert not path.exists() and lab.uploads() == 0


def test_the_newest_decision_wins(lab):
    path, sha = lab.drop()
    lab.agent.scan_once()
    lab.send(sha, "benign", at=2000.0)
    lab.agent.scan_once()
    assert path.exists()
    # A replayed older message changes nothing; a later decision does.
    assert not lab.send(sha, "malicious", at=1500.0)
    assert not lab.send(sha, "malicious", at=2000.0)
    lab.agent.scan_once()
    assert path.exists()
    assert lab.send(sha, "malicious", at=2001.0)
    lab.agent.scan_once()
    assert not path.exists()


def test_verdicts_survive_a_restart(lab):
    path, sha = lab.drop()
    lab.agent.scan_once()
    lab.send(sha, "benign")
    lab.agent.close()
    lab.build().agent.scan_once()
    assert path.exists()


def test_release_never_overwrites_a_newer_file(lab):
    path, sha = lab.drop()
    lab.agent.scan_once()
    path.write_text("the user's own file")
    lab.send(sha, "benign")
    lab.agent.scan_once()
    assert path.read_text() == "the user's own file"
    assert lab.agent._sha256(path.with_name("tool (restored).exe")) == sha


def test_a_changed_quarantine_copy_is_not_released(lab):
    path, sha = lab.drop()
    lab.agent.scan_once()
    subprocess.run(["icacls", str(lab.blocked()[0]), "/grant", f"{os.environ.get('USERNAME')}:F"],
                   capture_output=True, check=False)
    with lab.blocked()[0].open("ab") as stream:
        stream.write(b"tampered")
    lab.send(sha, "benign")
    lab.agent.scan_once()
    assert not path.exists() and len(lab.blocked()) == 1


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows feature")
def test_release_does_not_follow_a_swapped_folder(lab, tmp_path):
    inner = lab.folder / "inner"
    inner.mkdir()
    path = inner / "tool.exe"
    path.write_bytes(_pe_bytes())
    sha = lab.agent._sha256(path)
    lab.agent.scan_once()
    assert not path.exists()
    target = tmp_path / "System32"
    target.mkdir()
    inner.rmdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(inner), str(target)],
                   check=True, capture_output=True)
    lab.send(sha, "benign")
    lab.agent.scan_once()
    assert not list(target.iterdir()) and len(lab.blocked()) == 1


@pytest.mark.skipif(os.name != "nt", reason="alternate data streams")
def test_release_keeps_the_mark_of_the_web(lab):
    path, sha = lab.drop()
    Path(f"{path}:Zone.Identifier").write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\n")
    lab.agent.scan_once()
    lab.send(sha, "benign")
    lab.agent.scan_once()
    assert b"ZoneId=3" in Path(f"{path}:Zone.Identifier").read_bytes()


def test_forged_and_malformed_verdicts_are_rejected(key, tmp_path):
    sha = "a" * 64
    good = edr.sign(key[0], sha, "benign")
    assert verdicts.verify(good, key[1])["verdict"] == "benign"
    other = edr.load_key(_other(tmp_path))
    envelope = json.loads(good)
    changed = {**envelope, "payload": envelope["payload"].replace("benign", "malicious")}
    bare = {**envelope, "signature": base64.b64encode(
        key[0].sign(envelope["payload"].encode())).decode()}    # signed without the context
    for raw in (edr.sign(other, sha, "benign"), json.dumps(changed).encode(),
                json.dumps(bare).encode(), b"", None, b"\xff", b"[]", b"{}",
                b'{"payload": 1, "signature": 2}', b"x" * 100_000):
        with pytest.raises(verdicts.VerdictError):
            verdicts.verify(raw, key[1])
    for payload in ('{"sha256":"../x","verdict":"benign","decided_at":1}',
                    f'{{"sha256":"{sha}","verdict":"maybe","decided_at":1}}',
                    f'{{"sha256":"{sha}","verdict":"benign","decided_at":NaN}}', "[]"):
        raw = json.dumps({"payload": payload, "signature": base64.b64encode(
            key[0].sign(edr.CONTEXT + payload.encode())).decode()}).encode()
        with pytest.raises(verdicts.VerdictError):
            verdicts.verify(raw, key[1])


def _other(tmp_path):
    edr.ensure_key(tmp_path / "other.pem")
    return tmp_path / "other.pem"


def test_signing_refuses_bad_input_and_keeps_the_key(tmp_path, key):
    for sha, verdict in (("A" * 64, "benign"), ("a", "benign"), ("a" * 64, "unsure")):
        with pytest.raises(ValueError):
            edr.sign(key[0], sha, verdict)
    path = tmp_path / "keys" / "signing.pem"
    assert edr.ensure_key(path) == edr.ensure_key(path)


def test_set_verdict_key_only_changes_that_setting(tmp_path, key):
    config = json.loads((REPO / "agent" / "agent.example.json").read_text(encoding="utf-8"))
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    public = edr.public_text(key[0])
    assert endpoint_agent._set_verdict_key(path, public) == 0
    config["verdicts"]["public_key"] = public
    assert json.loads(path.read_text(encoding="utf-8")) == config
    assert endpoint_agent._set_verdict_key(path, "not a key") == 1
    assert json.loads(path.read_text(encoding="utf-8")) == config


def test_both_sides_agree_on_the_protocol():
    assert verdicts.CONTEXT == edr.CONTEXT
    assert {verdicts.MALICIOUS, verdicts.BENIGN} == set(edr.VERDICTS)
