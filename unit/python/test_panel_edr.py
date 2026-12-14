"""The console's EDR page: what it shows, what it starts and what it refuses.

Nothing here starts a VM, Kafka or an analysis: the one place a process is
created is replaced, and the tests pin the command it would have run.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "python"))

from panel.app import create_app  # noqa: E402
from panel.host import edr  # noqa: E402

SHA = "ab" * 32


class FakeProcess:
    def __init__(self, argv, **options):
        self.argv, self.options, self.code, self.signals = argv, options, None, []

    def poll(self):
        return self.code

    def send_signal(self, value):
        self.signals.append(value)


@pytest.fixture()
def client(tmp_path, monkeypatch):
    inbox, evidence = tmp_path / "inbox", tmp_path / "evidence"
    inbox.mkdir()
    (inbox / f"{SHA}.json").write_text(json.dumps({
        "sha256": SHA, "file_name": "setup.exe", "file_size": 5, "host": "pc",
        "status": "pending", "received_at": 1.0}), encoding="utf-8")
    results = evidence / "setup_dynamic" / "results"
    results.mkdir(parents=True)
    (results / "report.html").write_text("<p>hi</p>", encoding="utf-8")
    (results / "network_nic1.pcap").write_bytes(b"pcap")
    (evidence / "setup_dynamic" / "run.json").write_text(json.dumps({
        "status": "running", "sample": {"sha256": SHA}, "detonation_approved": True,
        "scores": {"static": {"score": None, "verdict": "not_applicable", "reason": "32-bit"},
                   "dynamic": {"score": None, "label": "not_finished"}}}), encoding="utf-8")
    cfg = {
        "run": {"evidence_dir": str(evidence), "duration_seconds": 120, "internet": False},
        "intake": {"inbox_dir": str(inbox), "max_sample_bytes": 1,
                   "kafka": {"bootstrap_servers": "127.0.0.1:1"}},
        "verdicts": {"enabled": True}, "active_vm": None, "vms": {},
    }
    monkeypatch.setattr(edr, "_config", lambda: cfg)
    monkeypatch.setattr(edr, "_receiver_running", lambda: False)
    monkeypatch.setattr(edr, "_job", None)
    monkeypatch.setattr(edr.config, "logs_dir", lambda: tmp_path / "logs")
    started = []

    def popen(argv, **options):
        started.append(FakeProcess(argv, **options))
        return started[-1]

    monkeypatch.setattr(edr.subprocess, "Popen", popen)
    app = create_app().test_client()
    app.started = started
    return app


def test_the_page_lists_samples_with_their_analyses(client):
    data = client.get("/api/edr").get_json()
    assert data["queue"][0]["runs"] == ["setup_dynamic"]
    run = data["runs"][0]
    # Marked running, but nothing holds the sandbox: it was cut off.
    assert run["status"] == "interrupted" and data["busy"] is False
    assert run["scores"]["static"]["score"] is None
    assert run["scores"]["static"]["label"] == "not_applicable"


def test_a_sample_is_never_run_unless_asked(client):
    assert client.post("/api/edr/analyse", json={"sha256": SHA}).status_code == 200
    argv = client.started[0].argv
    assert "--static-only" in argv and "--approve-dynamic" not in argv


def test_a_sandbox_run_has_no_internet_unless_asked(client):
    client.post("/api/edr/analyse", json={"sha256": SHA, "dynamic": True, "seconds": 60})
    argv = client.started[0].argv
    assert "--approve-dynamic" in argv and "--no-internet" in argv and "--internet" not in argv
    assert argv[argv.index("--duration") + 1] == "60"


@pytest.mark.parametrize("body", [
    {}, {"sha256": "../x"}, {"sha256": "cd" * 32}, {"sha256": SHA, "dynamic": "yes"},
    {"sha256": SHA, "dynamic": True, "seconds": 5}, {"sha256": SHA, "seconds": True},
])
def test_bad_requests_start_nothing(client, body):
    assert client.post("/api/edr/analyse", json=body).status_code in (400, 404)
    assert client.started == []


def test_another_web_page_cannot_start_a_run(client):
    """A cross-site form can only send a simple content type, which is ignored."""
    sent = client.post("/api/edr/analyse", data=json.dumps({"sha256": SHA}),
                       content_type="text/plain")
    assert sent.status_code == 400 and client.started == []


def test_one_run_at_a_time_and_one_stop_signal(client):
    assert client.post("/api/edr/stop").status_code == 409
    client.post("/api/edr/analyse", json={"sha256": SHA})
    assert client.post("/api/edr/analyse", json={"sha256": SHA}).status_code == 409
    client.post("/api/edr/stop")
    client.post("/api/edr/stop")            # must not interrupt the clean-up
    assert len(client.started[0].signals) == 1
    client.started[0].code = 130
    assert client.get("/api/edr").get_json()["job"]["state"] == "stopped"


def test_verdicts_go_through_the_signed_command(client, monkeypatch):
    calls = []

    def run(argv, **_options):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "sent", "")

    monkeypatch.setattr(edr.subprocess, "run", run)
    body = {"sha256": SHA, "verdict": "malicious", "reason": "--config evil"}
    assert client.post("/api/edr/verdict", json=body).status_code == 200
    assert calls[0][-4:] == ["verdict", "--reason=--config evil", SHA, "malicious"]
    assert client.post("/api/edr/verdict", json={**body, "verdict": "maybe"}).status_code == 400
    assert len(calls) == 1


def test_a_verdict_that_was_not_sent_says_so(client, monkeypatch):
    monkeypatch.setattr(edr.subprocess, "run", lambda argv, **_: subprocess.CompletedProcess(
        argv, 2, "", "x\nverdict was NOT sent: Kafka did not answer"))
    answer = client.post("/api/edr/verdict", json={"sha256": SHA, "verdict": "benign"})
    assert answer.status_code == 502 and "NOT sent" in answer.get_json()["error"]


def test_result_files_stay_inside_the_results_folder(client):
    page = client.get("/api/edr/runs/setup_dynamic/report.html")
    assert page.status_code == 200
    policy = page.headers["Content-Security-Policy"]
    assert "sandbox" in policy and "allow-scripts" not in policy
    capture = client.get("/api/edr/runs/setup_dynamic/network_nic1.pcap")
    assert capture.headers["Content-Disposition"].startswith("attachment")
    for path in ("setup_dynamic/run.json", "setup_dynamic/..%5crun.json",
                 "..%5cinbox/x", "nope/report.html"):
        assert client.get(f"/api/edr/runs/{path}").status_code == 404


# --- endpoints --------------------------------------------------------------

AGENT = "c" * 32


@pytest.fixture()
def endpoint(client, monkeypatch):
    """One PC that reported a suspicious program, and the commands sent to it."""
    inbox = Path(edr._config()["intake"]["inbox_dir"])
    edr._config()["commands"] = {"enabled": True}
    edr.records.agent_status(inbox, {"agent_id": AGENT, "host": "pc", "agent_version": "0.11.0",
                                     "watching": True})
    edr.records.endpoint_alert(inbox, {
        "agent_id": AGENT, "id": "a1", "host": "pc", "rule": "log_clearing", "severity": "high",
        "action": "none", "process": {"pid": 50, "started": 1700000000.25, "name": "x.exe"}})
    sent = []
    monkeypatch.setattr(edr.subprocess, "run", lambda argv, **_: (
        sent.append(argv[argv.index("command"):] if "command" in argv else argv),
        subprocess.CompletedProcess(argv, 0, "sent", ""))[1])
    client.inbox, client.sent = inbox, sent
    return client


def test_a_block_counts_only_when_the_agent_answered(endpoint):
    def state():
        sample = endpoint.get("/api/edr").get_json()["queue"][0]
        return [(c["host"], c["outcome"]) for c in sample["confirmations"]]

    def answer(outcome, verdict, decided_at):
        edr.records.verdict_result(endpoint.inbox, {
            "agent_id": AGENT, "host": "pc", "sha256": SHA, "outcome": outcome,
            "verdict": verdict, "decided_at": decided_at})

    def decide(verdict, at):
        edr.records.update(endpoint.inbox, SHA, lambda r: r.update(
            verdict={"verdict": verdict, "decided_at": at}))
    assert state() == []
    decide("malicious", 100.0)
    assert state() == [("pc", "waiting")]
    answer("quarantined", "malicious", 100.0)
    assert state() == [("pc", "quarantined")]
    decide("benign", 200.0)                     # the old answer is not about this decision
    assert state() == [("pc", "waiting")]
    answer("restored", "benign", 200.0)
    assert state() == [("pc", "restored")]


def test_every_pc_is_listed(endpoint):
    edr.records.add_sighting(endpoint.inbox, SHA, {"host": "second", "agent_id": "d" * 32})
    sample = endpoint.get("/api/edr").get_json()["queue"][0]
    assert [m["host"] for m in sample["machines"]] == ["pc", "second"]


def test_kill_takes_the_process_from_the_alert(endpoint):
    body = {"action": "kill", "alert_id": "a1", "agent_id": "e" * 32, "pid": 4}
    assert endpoint.post("/api/edr/command", json=body).status_code == 200
    assert endpoint.sent == [["command", AGENT, "kill", "--pid=50", "--started=1700000000.25"]]


@pytest.mark.parametrize("body", [
    {}, {"action": "kill"}, {"action": "kill", "alert_id": "no"}, {"action": "format"},
    {"action": "isolate"}, {"action": "isolate", "agent_id": "f" * 32},
])
def test_bad_commands_send_nothing(endpoint, body):
    assert endpoint.post("/api/edr/command", json=body).status_code in (400, 404)
    assert endpoint.sent == []


def test_isolate_and_dismiss(endpoint):
    assert endpoint.post("/api/edr/command", json={
        "action": "isolate", "agent_id": AGENT}).status_code == 200
    assert endpoint.sent == [["command", AGENT, "isolate"]]
    assert endpoint.post("/api/edr/alerts/dismiss", json={"id": "a1"}).status_code == 200
    assert endpoint.get("/api/edr").get_json()["alerts"] == []
    assert endpoint.post("/api/edr/alerts/dismiss", json={"id": "a1"}).status_code == 404


def test_an_unanswered_command_expires(endpoint):
    for number, until in ((1, 5.0), (2, 9e12)):
        edr.records.add_command(endpoint.inbox, {
            "id": str(number), "agent_id": AGENT, "action": "isolate", "issued_at": 1.0,
            "expires_at": until})
    states = [c["state"] for c in endpoint.get("/api/edr").get_json()["commands"]]
    assert states == ["sent", "expired"]


def test_the_report_has_no_links_the_console_cannot_open(tmp_path):
    from edr.host.results import render_report
    (tmp_path / "results").mkdir()
    (tmp_path / "static").mkdir()
    page = render_report(tmp_path, {
        "dropped_files": [{"path": "C:\\<b>.exe", "verdict": "malicious", "score": 99}],
        "scores": {"static": {"findings": {
            "capa": {"capabilities": [{"name": "log <keys>", "area": "collection"}], "packed": True},
            "yara": {"matches": [{"name": "R", "tags": ""}]}}}}})
    assert "href='../" not in page and str(tmp_path / "static") in page
    assert "C:\\&lt;b&gt;.exe" in page and "log &lt;keys&gt;" in page and "packed" in page


def test_no_run_starts_when_the_sandbox_is_missing(client, monkeypatch):
    cfg = edr._config()
    cfg.update(active_vm="v", vms={"v": {"backend": "virtualbox", "name": "sandbox",
                                         "clean_snapshot": "s", "guest_user": "u"}})
    monkeypatch.setattr(edr, "_list_vms", lambda _exe, what: '"Other" {1}\n' if what == "vms" else "")
    assert "no VM called" in client.get("/api/edr").get_json()["sandbox"]["missing"]
    answer = client.post("/api/edr/analyse", json={"sha256": SHA, "dynamic": True})
    assert answer.status_code == 409 and client.started == []
    assert client.post("/api/edr/analyse", json={"sha256": SHA}).status_code == 200    # static still works
