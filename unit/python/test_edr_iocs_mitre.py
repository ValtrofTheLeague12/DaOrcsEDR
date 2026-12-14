"""The list of indicators and the ATT&CK part of the report."""
import csv
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from edr.host import iocs, mitre, results  # noqa: E402


def test_indicators_leave_out_the_lab(tmp_path):
    flow = {"of_sample": True, "process": "bad.exe", "remote_port": 80}
    network = {"connections": [
        {**flow, "remote": "8.8.4.4", "host": "bad.example.com", "http": {"host": "bad.example.com", "path": "/x"}},
        {**flow, "remote": "10.0.2.3", "remote_port": 53}, {**flow, "remote": "192.168.56.1"},
        {**flow, "remote": "1.1.1.1", "of_sample": False}],
        "dns": [{"of_sample": True, "name": "bad.example.com", "answers": ["8.8.4.4"]},
                {"of_sample": True, "name": "bad.example.com.home.lan"},
                {"of_sample": True, "name": "4.4.8.8.in-addr.arpa"}, {"of_sample": False, "name": "windows.com"}]}
    found = iocs.collect(tmp_path, {"sample": {"sha256": "a" * 64, "name": "bad.exe"}}, network)
    assert [(i["type"], i["value"]) for i in found] == [
        ("SHA-256", "a" * 64), ("IP", "8.8.4.4"), ("Domain", "bad.example.com"), ("URL", "http://bad.example.com/x")]


def test_the_csv_never_holds_a_formula(tmp_path):
    iocs.write(tmp_path, [{"type": "Mutex", "value": "=cmd|'/c calc'!A1", "source": "In its memory", "detail": ""}])
    rows = list(csv.reader((tmp_path / "iocs.csv").open(encoding="utf-8-sig")))
    assert rows[0] == ["type", "value", "source", "detail"] and rows[1][1].startswith("'=")
    assert json.loads((tmp_path / "iocs.json").read_text(encoding="utf-8"))[0]["value"].startswith("=cmd")


def test_every_rule_has_a_known_technique():
    assert {r: t for r, t in mitre.RULES.items() if mitre.describe(t) is None} == {}


def test_techniques_say_why_and_the_surest_comes_first():
    static = {"emulation": {"attack": ["T1105 Ingress Tool Transfer"]}, "findings": {"capa": {
        "attack": ["Defense Evasion::Process Injection [T1055]"],
        "capabilities": [{"name": "write to another process", "attack": ["T1055"]}]}}}
    dynamic = {"signals": [{"rule": "backup_deletion", "description": "Deleted the backups"}]}
    found = mitre.collect(static, dynamic)
    assert [t["id"] for t in found] == ["T1490", "T1055", "T1105"]
    assert found[0]["seen"] == [["Sandbox", "Deleted the backups"]]
    assert "write to another process" in found[1]["seen"][0][1]
    assert found[0]["detect"] and found[0]["mitigate"] and found[0]["defend"]
    assert mitre.collect({}, {}) == []


def test_the_report_shows_both(tmp_path):
    run = {"run_id": "r1", "sample": {"sha256": "a" * 64, "name": "bad.exe"}, "scores": {"static": {}, "dynamic": {
        "signals": [{"rule": "backup_deletion", "description": "Deleted <b>the backups", "points": 60}]}}}
    items = [{"type": "Domain", "value": "<script>x", "source": "Looked up", "detail": ""}]
    (tmp_path / results.RESULTS).mkdir()
    iocs.write(tmp_path / results.RESULTS, items)
    page = results.render_report(tmp_path, run, None, indicators=items)
    assert "T1490" in page and "iocs.csv" in page
    assert "<script>x" not in page and "Deleted <b>the" not in page
