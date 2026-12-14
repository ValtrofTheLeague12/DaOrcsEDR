"""The agent acting on running programs, on commands, and reporting back."""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")
REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "agent"), str(REPO / "unit" / "python")]

import endpoint_agent  # noqa: E402
import response  # noqa: E402
import verdicts  # noqa: E402
from edr.host import commands as edr_commands  # noqa: E402
from test_agent_verdicts import key, lab  # noqa: E402, F401 - fixtures

needs_windows = pytest.mark.skipif(
    response.psutil is None or os.name != "nt", reason="needs psutil and Windows")


def reports(lab, event):  # noqa: F811
    return [m[2] for m in lab.producer.messages if m[2].get("event") == event]


# --- confirmed verdicts -----------------------------------------------------

def test_every_outcome_is_reported_once(lab):  # noqa: F811
    path, sha = lab.drop()
    lab.agent.scan_once()
    assert reports(lab, "verdict_result") == []         # no verdict, nothing to say
    lab.send(sha, "malicious")
    lab.send("f" * 64, "malicious")                     # a file this PC never had
    lab.agent.scan_once()
    assert [r["sha256"] for r in reports(lab, "verdict_result")] == [sha]   # not searched yet
    lab.agent.searcher.search()
    for _ in range(3):
        lab.agent.scan_once()
    assert {(r["sha256"], r["outcome"]) for r in reports(lab, "verdict_result")} == {
        (sha, "quarantined"), ("f" * 64, "not_present")}
    assert len(reports(lab, "verdict_result")) == 2
    lab.send(sha, "benign")
    lab.agent.scan_once()
    last = reports(lab, "verdict_result")[-1]
    assert (last["outcome"], last["verdict"]) == ("restored", "benign") and path.exists()
    assert last["agent_id"] == lab.agent.agent_id


def test_a_copy_that_appears_later_changes_the_report(lab):  # noqa: F811
    path, sha = lab.drop()
    path.unlink()
    lab.send(sha, "malicious")
    lab.agent.searcher.search()
    lab.agent.scan_once()
    assert reports(lab, "verdict_result")[-1]["outcome"] == "not_present"
    lab.drop()
    lab.agent.scan_once()
    assert reports(lab, "verdict_result")[-1]["outcome"] == "quarantined"


def test_a_block_that_does_not_work_says_so(lab):  # noqa: F811
    lab.agent.quarantine_enabled = False
    _, sha = lab.drop()
    lab.agent.scan_once()
    lab.send(sha, "malicious")
    lab.agent.scan_once()
    last = reports(lab, "verdict_result")[-1]
    assert last["outcome"] == "failed" and "switched off" in last["detail"]


def test_an_unconfirmed_report_is_sent_again(lab, monkeypatch):  # noqa: F811
    _, sha = lab.drop()
    lab.send(sha, "malicious")
    real = lab.producer.produce
    monkeypatch.setattr(lab.producer, "produce", lambda *a, callback, **k: real(
        *a, callback=lambda *_: callback("broker is down", None), **k))
    lab.agent.scan_once()
    monkeypatch.setattr(lab.producer, "produce", real)
    lab.agent.scan_once()
    lab.agent.scan_once()
    assert len(reports(lab, "verdict_result")) == 2


def test_a_database_from_an_older_agent_still_opens(tmp_path):
    path = tmp_path / "s.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE verdicts (sha256 TEXT PRIMARY KEY, verdict TEXT NOT NULL, "
                   "decided_at REAL NOT NULL, reason TEXT NOT NULL, run_id TEXT NOT NULL, "
                   "applied INTEGER NOT NULL DEFAULT 0)")
        db.execute("INSERT INTO verdicts VALUES ('a', 'malicious', 1, '', '', 1)")
    state = endpoint_agent.SampleState(path)
    assert [v["sha256"] for v in state.unreported_verdicts()] == ["a"]
    state.close()


def test_agent_id_survives_restarts_but_not_cloning(tmp_path, monkeypatch):
    cards = {"aa-01", "aa-02"}
    monkeypatch.setattr(endpoint_agent, "_network_cards", lambda: set(cards))

    def ask():
        state = endpoint_agent.SampleState(tmp_path / "s.sqlite3")
        try:
            return state.agent_id()
        finally:
            state.close()
    first = ask()
    cards.discard("aa-01")
    cards.add("aa-03")                          # one card swapped, one kept
    assert ask() == first
    cards.clear()
    assert ask() == first                       # nothing known: never a reason for a new id
    cards.add("bb-01")
    assert ask() != first


# --- commands ---------------------------------------------------------------

def order(key, agent_id, action, **kw):  # noqa: F811
    return edr_commands.sign(key[0], agent_id, action, **kw)[1]


def test_only_genuine_commands_are_accepted(key):  # noqa: F811
    agent = "a" * 32
    raw = order(key, agent, "kill", pid=50, started=1.5)
    assert response.verify_command(raw, key[1])["pid"] == 50
    changed = json.loads(raw)
    changed["payload"] = changed["payload"].replace('"pid":50', '"pid":51')
    from edr.host import verdicts as edr_verdicts
    verdict = edr_verdicts.sign(key[0], "b" * 64, "malicious")
    for bad in (json.dumps(changed).encode(), verdict, b"", b"{}", b"[]"):
        with pytest.raises(verdicts.VerdictError):
            response.verify_command(bad, key[1])
    with pytest.raises(verdicts.VerdictError):      # nor is a command a verdict
        verdicts.verify(raw, key[1])


def test_commands_run_once_and_only_here(lab, key, monkeypatch):  # noqa: F811
    done = []
    monkeypatch.setattr(response, "isolate", lambda servers: done.append(servers) or "isolated")
    monkeypatch.setattr(response, "release", lambda: done.append("release") or "open")
    monkeypatch.setattr(lab.agent, "_broker_servers", lambda: ["10.0.0.1:9092"])
    mine, now = lab.agent.agent_id, time.time()

    def give(agent, action, **kw):
        lab.agent.receive_command(response.verify_command(order(key, agent, action, **kw), key[1]))
    give("b" * 32, "isolate")
    assert done == [] and reports(lab, "command_result") == []
    for _ in range(2):
        give(mine, "isolate", now=now, command_id="1" * 32)
    assert done == [["10.0.0.1:9092"]] and lab.agent._isolated
    assert reports(lab, "agent_status")[-1]["isolated"] is True
    give(mine, "release", now=now - 5)              # older than what was already done
    assert len(done) == 1 and reports(lab, "command_result")[-1]["ok"] is False
    give(mine, "release", now=now + 1)
    assert done[-1] == "release" and not lab.agent._isolated
    give(mine, "isolate", now=now - 30 * 24 * 3600)
    assert "too late" in reports(lab, "command_result")[-1]["detail"]
    assert len(done) == 2


# --- isolation --------------------------------------------------------------

def test_every_address_but_the_allowed_ones_is_blocked():
    networks = [ipaddress.ip_network(n) for n in response.blocked_ranges(["192.168.56.1", "192.168.56.1"])]
    v4 = [n for n in networks if n.version == 4]
    assert sum(n.num_addresses for n in v4) == 2 ** 32 - 2
    for address, blocked in (("192.168.56.1", False), ("255.255.255.255", False),
                             ("192.168.56.2", True), ("8.8.8.8", True), ("10.0.0.1", True)):
        assert any(ipaddress.ip_address(address) in n for n in v4) is blocked
    assert sum(n.num_addresses for n in networks if n.version == 6) == 2 ** 128


def test_isolation_refuses_what_could_not_be_undone():
    for servers in (["kafka.local:9092"], ["192.168.56.1:9092", "DESKTOP:9092"], ["127.0.0.1:9092"], []):
        with pytest.raises(response.ResponseError):
            response.broker_addresses(servers)
    assert response.broker_addresses(["10.0.0.1:9092", "10.0.0.1:9093"]) == ["10.0.0.1"]


def test_isolation_checks_the_firewall():
    class Firewall:
        rules, off, refuses, scripts = 0, "0", False, ()

        def __call__(self, script):
            self.scripts += (script,)
            if "Get-NetFirewallProfile" in script:
                return self.off
            if "New-NetFirewallRule" in script:
                self.rules = 1 if self.refuses else 2
            elif "Remove-NetFirewallRule" in script:
                self.rules = 0
            else:
                return str(self.rules)
            return ""
    good = Firewall()
    assert "10.0.0.1" in response.isolate(["10.0.0.1:9092"], good) and good.rules == 2
    off = Firewall()
    off.off = "1"
    with pytest.raises(response.ResponseError):
        response.isolate(["10.0.0.1:9092"], off)
    assert off.rules == 0
    half = Firewall()
    half.refuses = True                         # one rule of two: worse than none, so undo it
    with pytest.raises(response.ResponseError):
        response.isolate(["10.0.0.1:9092"], half)
    assert half.rules == 0


# --- running programs (real ones) -------------------------------------------

@pytest.fixture
def program(tmp_path):
    """A harmless program of our own that runs for a minute."""
    path = tmp_path / "Downloads" / "tool.exe"
    path.parent.mkdir(exist_ok=True)
    shutil.copy(Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32" / "PING.EXE", path)
    started = []

    def run(*extra):
        process = subprocess.Popen([str(path), "-n", "60", "127.0.0.1", *extra],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(process)
        return process
    yield path, run
    for process in started:
        process.kill()
        process.wait()


@needs_windows
def test_kill_checks_that_it_is_the_same_process(program):
    _, run = program
    process = run()
    started = response.psutil.Process(process.pid).create_time()
    assert "already ended" in response.end_by_id(process.pid, started - 100)
    assert process.poll() is None
    assert "ended tool.exe" in response.end_by_id(process.pid, started)
    assert process.wait(5) is not None
    assert "already ended" in response.end_by_id(process.pid, started)


@needs_windows
def test_windows_and_the_agent_are_never_ended():
    for process in (response.psutil.Process(4), response.psutil.Process(os.getpid())):
        with pytest.raises(response.ResponseError):
            response.end_process(process)

    class Named:
        pid = 99999

        def __init__(self, path):
            self._path = path

        def name(self):
            return "svchost.exe"

        def exe(self):
            return self._path
    root = os.environ["SystemRoot"]
    assert response.may_end(Named(root + "\\System32\\svchost.exe"))
    assert response.may_end(Named(""))
    assert response.may_end(Named("C:\\Users\\u\\svchost.exe")) is None


@needs_windows
def test_a_running_malicious_file_is_ended_and_quarantined(lab, program):  # noqa: F811
    path, run = program
    process = run()
    sha = lab.agent._sha256(path)
    lab.send(sha, "malicious")
    lab.agent.scan_once()
    assert process.wait(5) is not None and not path.exists() and len(lab.blocked()) == 1
    assert reports(lab, "verdict_result")[-1]["outcome"] == "quarantined"


@needs_windows
def test_watcher_ends_known_malware_and_reports_commands(tmp_path, program):
    path, run = program
    sha = endpoint_agent.EndpointAgent._sha256(path)
    bad, alerts, moved = set(), [], []
    watcher = response.ProcessWatcher(
        lambda s: "malicious" if s in bad else None, lambda: bool(bad), alerts.append,
        lambda p, s: moved.append((p, s)))
    watcher.poll(commands=False)
    quiet = run()
    watcher.poll()
    assert alerts == [] and quiet.poll() is None
    loud = run("wevtutil", "cl", "Security")        # only the words; ping ignores them or stops
    watcher.poll()
    watcher.poll()
    if alerts:                                      # ping may end before it is looked at
        assert alerts[0]["rule"] == "log_clearing" and alerts[0]["action"] == "none"
        assert alerts[0]["process"]["sha256"] == sha
    loud.kill()
    alerts.clear()
    bad.add(sha)
    watcher.check_running()                         # a verdict about something already running
    assert quiet.wait(5) is not None
    assert (alerts[0]["rule"], alerts[0]["action"]) == ("malicious_program", "ended")
    assert moved == [(path, sha)]


@needs_windows
def test_blocking_the_hash_of_a_windows_program_does_not_end_it(monkeypatch):
    alerts = []
    ping = Path(os.environ["SystemRoot"]) / "System32" / "PING.EXE"
    process = subprocess.Popen([str(ping), "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        watcher = response.ProcessWatcher(
            lambda _s: "malicious", lambda: True, alerts.append, lambda *_: pytest.fail("moved"))
        watcher._inspect(response.psutil.Process(process.pid), True)
        assert process.poll() is None and alerts[0]["action"] == "none"
    finally:
        process.kill()
        process.wait()


def test_alerts_are_limited(monkeypatch):
    alerts = []
    watcher = response.ProcessWatcher(lambda _s: None, lambda: False, alerts.append)
    for number in range(50):
        for _ in range(2):
            watcher._send(("rule", str(number)), {}, "rule", "", "high", "none")
    assert len(alerts) == response.MAX_ALERTS_PER_MINUTE


def test_the_edr_understands_every_report(lab, key, tmp_path):  # noqa: F811
    """Both halves are written apart; this is where a renamed field shows up."""
    from edr.host import records
    inbox, (path, sha) = tmp_path / "inbox", lab.drop()
    inbox.mkdir()
    (inbox / f"{sha}.json").write_text(json.dumps({"sha256": sha}), encoding="utf-8")
    command, raw = edr_commands.sign(key[0], lab.agent.agent_id, "kill", pid=2 ** 30, started=1.0)
    records.add_command(inbox, command)
    lab.send(sha, "malicious")
    lab.agent.scan_once()
    lab.agent.send_status()
    lab.agent.receive_command(response.verify_command(raw, key[1]))
    lab.agent._process_alert({"id": "1" * 32, "rule": "r", "description": "d", "severity": "high",
                              "action": "none", "process": {"pid": 9, "started": 1.5, "name": "x"}})
    for _, _, message in lab.producer.messages:
        if message["event"] in records.HANDLERS:
            records.HANDLERS[message["event"]](inbox, message)
    agent = records.agents(inbox)[lab.agent.agent_id]
    assert agent["version"] == endpoint_agent.VERSION and agent["isolated"] is False
    result = records.load(inbox / f"{sha}.json", {})["endpoints"][lab.agent.agent_id]
    assert (result["outcome"], result["verdict"]) == ("quarantined", "malicious")
    assert records.commands(inbox)[0]["state"] in ("done", "failed")
    assert records.alerts(inbox)[0]["process"]["started"] == 1.5
