"""Threat intelligence, automatic decisions and the CTI server."""
from __future__ import annotations

import json
import sys
import tarfile
from pathlib import Path

import pytest

pytest.importorskip("yaml")
REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "python")]

from edr.host import autopilot, records, status, threat_intel  # noqa: E402
from panel.artifacts import cti_share  # noqa: E402

SHA = "cd" * 32


def report(**item):
    return {"artifacts": [{"type": "sha256", "value": SHA, "verdict": "unknown", "findings": [], **item}],
            "providers": [{"provider": "virustotal", "queries": 1, "errors": 0},
                          {"provider": "otx", "queries": 1, "errors": 1},
                          {"provider": "urlhaus", "queries": 1, "errors": 0}]}


def test_the_lookup_is_summarised():
    found = threat_intel.summarise(report(verdict="malicious", families=["AgentTesla"], findings=[
        {"provider": "virustotal", "verdict": "malicious", "summary": "51/70 engines",
         "references": ["javascript:alert(1)", "https://www.virustotal.com/gui/x"]}]), SHA)
    assert found["verdict"] == "malicious" and found["families"] == ["AgentTesla"]
    assert found["answers"][0]["service"] == "VirusTotal"
    assert found["answers"][0]["link"] == "https://www.virustotal.com/gui/x"
    assert found["no_record"] == ["URLhaus"] and found["no_answer"] == ["AlienVault OTX"]


def test_silence_is_not_an_answer():
    nothing = report()
    for provider in nothing["providers"]:
        provider["errors"] = 1
    assert threat_intel.summarise(nothing, SHA)["status"] == "failed"
    assert threat_intel.summarise({}, SHA)["status"] == "failed"
    assert threat_intel.summarise(report(value="00" * 32), SHA)["status"] == "failed"


def test_only_the_hash_is_asked_about():
    import yaml
    plan = yaml.safe_load((REPO / "pipelines" / "edr_cti.yaml").read_text(encoding="utf-8"))
    assert plan["phases"] == ["cti"]            # with `strings` it would send the file's addresses too


def test_a_failed_lookup_never_fails_the_analysis():
    def broken(*_):
        raise RuntimeError("boom")
    assert threat_intel.lookup("x", SHA, {}, broken) == {"status": "failed", "error": "boom"}


# --- decisions --------------------------------------------------------------

BAD = {"status": "complete", "verdict": "malicious", "families": [],
       "answers": [{"id": "virustotal", "service": "VirusTotal", "verdict": "malicious"}]}
KNOWN = {"status": "complete", "verdict": "benign", "families": [],
         "answers": [{"id": "circl_hashlookup", "service": "CIRCL", "verdict": "benign"}]}
CLEAN = {**KNOWN, "answers": [{"id": "virustotal", "service": "VirusTotal", "verdict": "benign"}]}
MOZILLA = {"valid": True, "signer": "Mozilla Corporation"}


def decide(intel=None, model=None, sandbox=None, signature=None, verdicts=True,
           sandbox_reliable=False, auto_sandbox=False, **auto):
    cfg = {"verdicts": {"enabled": verdicts}, "auto": {
        "block_malicious": True, "release_known": True, "trusted_publishers": [], "sandbox": auto_sandbox, **auto}}
    found = autopilot.decision(cfg, {"intel": intel or {}, "model": model, "sandbox": sandbox,
                                     "signature": signature or {}, "sandbox_reliable": sandbox_reliable})
    return found and found[0]


@pytest.mark.parametrize("case, verdict", [
    (dict(intel=BAD), "malicious"),
    (dict(model="malicious", sandbox=60), "malicious"),
    (dict(model="malicious"), None),                    # the model alone is never enough
    (dict(model="malicious", sandbox=59), None),
    (dict(sandbox=79), None),
    (dict(sandbox=80), "malicious"),                    # no model knows scripts or 32-bit programs
    (dict(model="suspicious", sandbox=60), "malicious"),
    (dict(model="benign", sandbox=10, sandbox_reliable=True), None),          # the switch is off
    (dict(model="benign", sandbox=10, sandbox_reliable=True, auto_sandbox=True), "benign"),
    (dict(model="benign", sandbox=10, auto_sandbox=True), None),              # it did not run properly
    (dict(sandbox=10, sandbox_reliable=True, auto_sandbox=True), None),       # nobody vouches for it
    (dict(sandbox=10, sandbox_reliable=True, auto_sandbox=True, signature=MOZILLA), "benign"),
    (dict(intel={**BAD, "verdict": "suspicious"}), None),
    (dict(intel=BAD, block_malicious=False), None),
    (dict(intel=BAD, verdicts=False), None),
    (dict(intel=BAD, signature=MOZILLA, trusted_publishers=["mozilla corporation"]), None),
    (dict(intel=BAD, signature=MOZILLA), "malicious"),
    (dict(intel={**KNOWN, "verdict": "malicious"}), None),    # the services disagree
    (dict(intel=KNOWN), "benign"),
    (dict(intel=KNOWN, sandbox=0), "benign"),
    (dict(intel=KNOWN, sandbox=25), None),
    (dict(intel=KNOWN, model="malicious"), None),
    (dict(intel=KNOWN, release_known=False), None),
    (dict(intel={**KNOWN, "verdict": "suspicious"}), None),
    (dict(intel=CLEAN), None),                          # "no engine complains" is not "known"
    (dict(), None),
])
def test_only_clear_cases_are_decided(case, verdict):
    assert decide(**case) == verdict


@pytest.fixture
def world(tmp_path):
    inbox, evidence = tmp_path / "inbox", tmp_path / "evidence"
    inbox.mkdir()
    records.atomic_json(status.record_path(inbox, SHA), {
        "sha256": SHA, "file_name": "x.exe", "status": "pending", "received_at": 1})
    results = evidence / "x_static" / "results"
    results.mkdir(parents=True)
    (results / "report.html").write_text("report", encoding="utf-8")
    (results / "scores.json").write_text(json.dumps(
        {"static": {"score": 1, "verdict": "benign", "threat_intel": BAD}}), encoding="utf-8")
    records.atomic_json(evidence / "x_static" / "run.json",
                        {"status": "awaiting_approval", "sample": {"sha256": SHA}})
    return {"intake": {"inbox_dir": str(inbox)}, "run": {"evidence_dir": str(evidence)},
            "verdicts": {"enabled": True}, "auto": {"block_malicious": True}}


def test_a_waiting_file_is_decided_once_and_never_against_a_person(world):
    inbox, sent = world["intake"]["inbox_dir"], []

    def send(_cfg, _inbox, sha, verdict, reason):
        sent.append((verdict, reason))
        records.update(inbox, sha, lambda r: r.update(verdict={"verdict": verdict}))
    pilot = autopilot.Autopilot(world, None, send)
    assert pilot.decide_waiting() == 1 and pilot.decide_waiting() == 0
    assert sent == [("malicious", "Automatic: known malware to VirusTotal")]
    records.update(inbox, SHA, lambda r: r.update(verdict={"verdict": "benign", "by": "operator"}))
    assert pilot.decide_waiting() == 0


def test_nothing_is_decided_when_it_is_off_or_unfinished(world):
    pilot = autopilot.Autopilot(world, None, lambda *_: pytest.fail("decided"))
    world["auto"]["block_malicious"] = False
    assert pilot.decide_waiting() == 0
    world["auto"]["block_malicious"] = True
    run = Path(world["run"]["evidence_dir"]) / "x_static" / "run.json"
    records.atomic_json(run, {"status": "failed", "sample": {"sha256": SHA}})
    assert pilot.decide_waiting() == 0


def test_kafka_away_is_tried_again(world):
    def away(*_):
        raise OSError("no broker")
    pilot = autopilot.Autopilot(world, None, away)
    assert pilot.decide_waiting() == 0
    assert "verdict" not in records.load(status.record_path(world["intake"]["inbox_dir"], SHA), {})


# --- the CTI server ---------------------------------------------------------

def test_sharing_adds_one_row_and_leaves_the_program_out(world, tmp_path):
    repo, results = tmp_path / "repo", Path(world["run"]["evidence_dir"]) / "x_static" / "results"
    (repo / "stix-server" / "config").mkdir(parents=True)
    (repo / "stix-server" / "config" / "cti_config.json").write_text(
        '{"server": {"ip": "192.168.56.1", "port": 10000}}', encoding="utf-8")
    catalog = repo / "stix-server" / "artifact_catalog.json"
    catalog.write_text('[{"sample_name": "other"}]', encoding="utf-8")
    (results / "dropped.exe").write_bytes(b"MZ")
    for _ in range(2):                          # sharing again replaces it
        answer = cti_share.share(repo, "x_static", results, {"file_name": "x.exe", "file_size": 2048})
    assert answer["url"] == "http://192.168.56.1:10000/artifact/x_static"
    assert [r["sample_name"] for r in json.loads(catalog.read_text(encoding="utf-8"))] == ["other", "x_static"]
    bundle = repo / "stix-server" / "exported_evidence" / "x_static_artifact"
    with tarfile.open(bundle / "x_static_evidence.tar.gz") as tar:
        assert sorted(tar.getnames()) == ["x_static/report.html", "x_static/scores.json"]
    assert list(cti_share.shared(repo)["runs"]) == ["x_static"]
    cti_share.unshare(repo, "x_static")
    assert not bundle.exists() and cti_share.shared(repo)["runs"] == {}
    assert len(json.loads(catalog.read_text(encoding="utf-8"))) == 1


def test_sharing_never_touches_what_is_not_its_own(world, tmp_path):
    results = Path(world["run"]["evidence_dir"]) / "x_static" / "results"
    other = tmp_path / "stix-server" / "exported_evidence" / "notepad_artifact"
    other.mkdir(parents=True)
    (other / "manifest.json").write_text('{"artifact": "notepad"}', encoding="utf-8")
    for call in (lambda: cti_share.share(tmp_path, "notepad", results, {}),
                 lambda: cti_share.unshare(tmp_path, "notepad"),
                 lambda: cti_share.share(tmp_path, "../../x", results, {})):
        with pytest.raises(cti_share.ShareError):
            call()
    assert (other / "manifest.json").is_file()


def test_the_lookup_asks_about_the_file_that_is_analysed(tmp_path, monkeypatch):
    import hashlib
    from edr.host import static_analyzer
    sample = tmp_path / "a.exe"
    sample.write_bytes(b"MZ data")
    asked = []
    monkeypatch.setattr(static_analyzer, "analyze_sample_cli", lambda *_a: {"status": "complete"})
    monkeypatch.setattr(static_analyzer, "check_signature", lambda _p: {})
    monkeypatch.setattr(threat_intel, "lookup",
                        lambda _path, sha, *_a: (asked.append(sha), {"status": "complete"})[1])
    result = static_analyzer.analyze(sample, {"mode": "cli", "threat_intel": True})
    assert asked == [hashlib.sha256(b"MZ data").hexdigest()]
    assert result["threat_intel"] == {"status": "complete"}
    static_analyzer.analyze(sample, {"mode": "cli", "threat_intel": False})
    assert len(asked) == 1
