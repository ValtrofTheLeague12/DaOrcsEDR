"""What the endpoint user is told about a file, and when."""

import threading
import time

import pytest

from test_agent_verdicts import key, lab  # noqa: F401 - fixtures
import endpoint_agent


def statuses(lab):  # noqa: F811
    seen = [message.split(":")[0] for message in lab.told]
    lab.told.clear()
    return seen


def test_blocked_then_released(lab):  # noqa: F811
    _path, sha256 = lab.drop()
    lab.agent.scan_once()
    assert statuses(lab) == ["ANALYZING", "BLOCKED"]
    lab.send(sha256, "benign")
    lab.agent.scan_once()
    assert statuses(lab) == ["RELEASED"]
    lab.agent.scan_once()
    assert statuses(lab) == []


def test_low_score_file_then_malicious(lab):  # noqa: F811
    lab.agent.close()
    lab.build(min_score=100)
    path, sha256 = lab.drop()
    lab.agent.scan_once()
    assert path.exists() and statuses(lab) == ["ANALYZING"]
    lab.send(sha256, "malicious")
    lab.agent.scan_once()
    assert "found it malicious" in lab.told[0]
    assert statuses(lab) == ["BLOCKED"] and not path.exists()


def test_low_score_file_then_benign(lab):  # noqa: F811
    lab.agent.close()
    lab.build(min_score=100)
    path, sha256 = lab.drop()
    lab.agent.scan_once()
    statuses(lab)
    lab.send(sha256, "benign")
    lab.agent.scan_once()
    lab.agent.scan_once()
    assert path.exists() and statuses(lab) == ["SAFE"]


def test_a_replaced_file_is_not_called_safe(lab):  # noqa: F811
    lab.agent.close()
    lab.build(min_score=100)
    path, sha256 = lab.drop()
    lab.agent.scan_once()
    statuses(lab)
    path.write_bytes(b"something else entirely")
    lab.send(sha256, "benign")
    lab.agent._apply_verdicts()
    assert statuses(lab) == []


def test_undelivered_file_is_not_announced(lab):  # noqa: F811
    lab.drop()
    lab.agent._confirm_deliveries(False, {})
    assert statuses(lab) == []


def test_switched_off(lab):  # noqa: F811
    lab.agent.notify_enabled = False
    lab.drop()
    lab.agent.scan_once()
    assert statuses(lab) == []


def test_names_cannot_forge_extra_lines():
    assert endpoint_agent._printable("a\nSAFE: b\u202egpj.exe") == "a?SAFE: b?gpj.exe"
    assert len(endpoint_agent._printable("x" * 300)) == 80


def test_notifier_never_blocks_and_combines(monkeypatch):
    boxes, close = [], threading.Event()

    def box(_title, text):
        boxes.append(text)
        close.wait(5)

    monkeypatch.setattr(endpoint_agent, "notify_user", box)
    monkeypatch.setattr(endpoint_agent, "NOTIFY_GATHER_SECONDS", 0.05)
    notifier = endpoint_agent.Notifier()
    started = time.monotonic()
    notifier.add("first")
    while not boxes and time.monotonic() - started < 5:
        time.sleep(0.01)
    for number in range(8):
        notifier.add(f"file {number}")
    assert boxes == ["first"] and time.monotonic() - started < 4
    close.set()
    while notifier._running and time.monotonic() - started < 10:
        time.sleep(0.01)
    assert len(boxes) == 2
    assert boxes[1].startswith("file 7") and boxes[1].endswith("... and 3 more")
    notifier.add("later")  # the worker starts again after going idle
    while len(boxes) < 3 and time.monotonic() - started < 10:
        time.sleep(0.01)
    assert boxes[2] == "later"


def test_only_active_desktops_get_a_message(monkeypatch):
    win32ts = pytest.importorskip("win32ts")
    sent = []
    monkeypatch.setattr(win32ts, "WTSEnumerateSessions", lambda: [
        {"SessionId": 0, "State": win32ts.WTSDisconnected},
        {"SessionId": 1, "State": win32ts.WTSActive},
        {"SessionId": 2, "State": win32ts.WTSDisconnected}])
    monkeypatch.setattr(endpoint_agent, "_send_box", lambda session, *_rest: sent.append(session))
    assert endpoint_agent.notify_user("t", "m") is True
    assert sent == [1]
