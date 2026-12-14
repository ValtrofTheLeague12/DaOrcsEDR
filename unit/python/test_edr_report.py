"""The overall threat level, the report's pictures and video, emulation, and the console's new routes."""
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest
from PIL import Image

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from edr.host import emulation, results, screens, status, threat  # noqa: E402
from test_panel_edr import SHA, client, edr  # noqa: E402,F401


def intel(verdict, *services):
    return {"status": "complete", "verdict": verdict, "families": [],
            "answers": [{"service": s, "verdict": verdict, "summary": "seen"} for s in services]}


@pytest.mark.parametrize("static, dynamic, level, score", [
    # Known malware counts even when nothing else was seen.
    ({"threat_intel": intel("malicious", "VirusTotal")}, {}, "malicious", 95),
    # The model calls some honest installers malicious, so alone it only raises suspicion.
    ({"score": 100, "verdict": "malicious"}, {}, "suspicious", 60),
    ({"score": 100, "verdict": "malicious"}, {"score": 80}, "malicious", 90),
    ({"score": 20, "verdict": "benign"}, {"score": 10}, "quiet", 10),
    # Nothing found is not "safe" while the sandbox never ran, and no evidence is no score.
    ({"score": 20, "verdict": "benign"}, {}, "unchecked", 7),
    ({}, {}, "unknown", None),
])
def test_the_threat_level(static, dynamic, level, score):
    found = threat.assess({"static": {"status": "complete", **static}, "dynamic": dynamic})
    assert (found["level"], found["score"]) == (level, score)


def test_a_picture_is_never_reported_as_not_run():
    checks = {"kind": "picture", "findings": []}
    found = threat.assess({"static": {"status": "complete", "score": 0, "file_checks": checks,
                                      "threat_intel": intel("unknown")}, "dynamic": {}})
    assert found["level"] == "quiet" and found["missing"] == []


def test_only_screens_that_changed_are_shown(tmp_path):
    out = tmp_path / "results"
    out.mkdir()
    (tmp_path / "artifacts").mkdir()
    events = []
    for number, colour in enumerate(("blue", "blue", "red", "red")):
        Image.new("RGB", (320, 240), colour).save(tmp_path / "artifacts" / f"shot_{number}.png")
        events.append({"type": "screenshot", "ts_utc": f"2026-12-14T10:00:{10 + number * 10}+00:00",
                       "data": {"name": f"shot_{number}.png"}})
    events.append({"type": "screenshot", "ts_utc": "2026-12-14T10:01:00+00:00",
                   "data": {"name": "../../run.json"}})
    (tmp_path / "events.jsonl").write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    story = screens.collect(tmp_path, out, "2026-12-14T10:00:00+00:00")
    assert story == [{"file": "screen_01.jpg", "seconds": 10}, {"file": "screen_02.jpg", "seconds": 30}]


def test_the_report_shows_the_video_the_screens_and_the_level(tmp_path):
    out = tmp_path / "results"
    out.mkdir()
    for name in ("recording.webm", "screen_01.jpg"):
        (out / name).write_bytes(b"x")
    page = results.render_report(tmp_path, {
        "detonation_approved": True, "screens": [{"file": "screen_01.jpg", "seconds": 65}],
        "intake": {"file_name": "<b>.exe"},
        "scores": {"static": {"status": "complete", "threat_intel": intel("malicious", "VirusTotal"),
                              "emulation": {"status": "skipped", "error": "no memory"}},
                   "dynamic": {"score": 50, "signals": [{"rule": "backup_deletion", "points": 50,
                                                         "description": "Deletes <i>backups</i>"}]}}})
    assert "recording.webm" in page and "1:05" in page and "T1490" in page and "no memory" in page
    assert "<b>.exe" not in page and "<i>backups" not in page and "Malicious" in page


def test_the_emulator_summary_is_short_and_clean():
    found = emulation.summarise({
        "end": "UC_ERR_INSN_INVALID at 0x1", "elapsed_s": 3.2, "arch": "x86",
        "api_counts": {"CreateFileA": 2, "Sleep": 1}, "attack_hints": {"a": "T1055 Process Injection"},
        "iocs": ["https://evil.test/a", "Global\\mutex", "body.rs", "https://"],
        "dump_index": [{"pe": True}, {"pe": False}]})
    assert found["calls"] == 3 and found["addresses"] == ["https://evil.test/a"]
    assert found["mutexes"] == ["Global\\mutex"] and found["memory_images"] == 1
    assert not found["finished"] and "processor instructions" in found["end"]


def test_no_emulation_without_memory(monkeypatch, tmp_path):
    helper = type("Vm", (), {
        "load_vm_info": staticmethod(lambda: {"VM_NAME": "lab", "VM_IP": "192.0.2.1"}),
        "is_vm_running": staticmethod(lambda _n: (False, "")),
        "does_qiling_vm_exists": staticmethod(lambda _n: (True, "")),
        "start_vm": staticmethod(lambda _n: pytest.fail("must not start"))})()
    monkeypatch.setattr(emulation, "_helper", lambda: helper)
    monkeypatch.setattr(emulation, "_normal_memory", lambda *_: None)
    monkeypatch.setattr(emulation, "_memory", lambda *_: 7132)
    monkeypatch.setattr(emulation, "free_memory_mb", lambda: 900)
    monkeypatch.setattr(emulation.Path, "is_dir", lambda _p: True)
    (tmp_path / "a.bin").write_bytes(b"MZ")
    found = emulation.run(tmp_path / "a.bin", "a" * 64, None, {})
    assert found["status"] == "skipped" and "900 MB are free" in found["error"]
    assert emulation.run(tmp_path / "a.bin", "a" * 64, None, {"emulation_start_vm": False})["error"] \
        == "the VM lab is off"


def test_hashes_are_blocked_from_the_console(client, monkeypatch):  # noqa: F811
    asked = []

    def run(argv, **options):
        asked.append((argv[argv.index("blocklist"):], options["input"]))
        return edr.subprocess.CompletedProcess(argv, 0, json.dumps(
            {"added": ["a" * 64], "refused": {}, "already": [], "unreadable": []}), "")
    monkeypatch.setattr(edr.subprocess, "run", run)
    answer = client.post("/api/edr/blocklist", json={"action": "add", "text": "a" * 64 + " note"})
    assert answer.get_json()["added"] == ["a" * 64]
    assert asked == [(["blocklist", "add", "-"], "a" * 64 + " note")]     # typed, never an argument
    assert client.post("/api/edr/blocklist", json={"action": "remove", "sha256": "--x"}).status_code == 400
    assert client.post("/api/edr/blocklist", json={"action": "remove", "sha256": "b" * 64}).status_code == 200
    assert asked[-1][0] == ["blocklist", "remove", "b" * 64]


def test_the_blocklist_and_each_pc_are_in_the_snapshot(client):  # noqa: F811
    inbox = Path(edr._config()["intake"]["inbox_dir"])
    edr.records.agent_status(inbox, {"agent_id": "1" * 32, "host": "pc", "agent_version": "0.12.0",
                                     "search": {"running": True, "files": 7}})
    edr.records.update_shared(inbox, "blocklist", {}, lambda _: {
        "a" * 64: {"note": "Emotet", "added_at": 5.0, "by": "operator", "decided_at": 5.0}})
    data = client.get("/api/edr").get_json()
    entry = data["blocklist"]["entries"][0]
    assert entry["note"] == "Emotet" and entry["confirmations"][0]["outcome"] == "waiting"
    assert data["agents"][0]["search"]["running"] is True


def test_a_file_added_by_hand_joins_the_queue(client):  # noqa: F811
    edr._config()["intake"]["max_sample_bytes"] = 100
    inbox = Path(edr._config()["intake"]["inbox_dir"])

    def send(content, name="..\\..\\a<b>.zip"):
        return client.post("/api/edr/upload", data={"file": (io.BytesIO(content), name)})
    sha256 = send(b"hello").get_json()["sha256"]
    record = json.loads((inbox / f"{sha256}.json").read_text())
    assert record["status"] == "pending" and (inbox / f"{sha256}.bin").read_bytes() == b"hello"
    assert "<" not in record["file_name"] and "\\" not in record["file_name"]
    assert send(b"x" * 101).status_code == 413 and send(b"").status_code == 400
    assert list(inbox.glob("*.tmp")) == []


def test_the_file_level_joins_the_newest_static_and_sandbox_results():
    def run(static, dynamic):
        return {"sha256": SHA, "status": "complete", "scores": {"static": static, "dynamic": dynamic}}
    runs = [run({"status": "complete", "score": 10, "label": "benign"}, {"score": None}),
            run({"status": "complete", "score": 90, "label": "malicious"}, {"score": 85, "signals": []})]
    found = status.threat(runs, SHA)
    assert found["score"] == 85 and found["level"] == "malicious"
    assert status.threat(runs, "f" * 64) is None


def test_the_cti_server_shows_report_files_and_nothing_else(tmp_path):
    pytest.importorskip("flask")
    from jinja2 import Environment, FileSystemLoader
    stix = REPO / "stix-server"
    code = Environment(loader=FileSystemLoader(stix / "templates")).get_template("server.py.j2").render()
    (tmp_path / "server.py").write_text(code, encoding="utf-8")
    (tmp_path / "cti_auth.py").write_bytes((stix / "cti_auth.py").read_bytes())
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "cti_config.json").write_text('{"server": {"ip": "127.0.0.1", "port": 10000}}')
    bundle = tmp_path / "exported_evidence" / "x_artifact"
    (bundle / "view").mkdir(parents=True)
    (bundle / "view" / "report.html").write_text("<p>report</p>")
    (bundle / "view" / "notes.txt").write_text("no")
    (bundle / "manifest.json").write_text("{}")
    (tmp_path / "artifact_catalog.json").write_text(json.dumps([
        {"sample_name": "x", "bundle_name": "x_artifact", "edr": {"status": "complete"}}, {"sample_name": "old"}]))
    sys.path.insert(0, str(tmp_path))
    try:
        spec = importlib.util.spec_from_file_location("cti_server_under_test", tmp_path / "server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(tmp_path))
    app = module.create_app()
    assert app.test_client().get("/evidence/x/report.html").status_code in (302, 401, 403)  # the login gate
    app.before_request_funcs = {}
    browser = app.test_client()
    shown = browser.get("/evidence/x/report.html")
    assert shown.status_code == 200 and "sandbox" in shown.headers["Content-Security-Policy"]
    for path in ("x/notes.txt", "x/manifest.json", "x/..%2Fmanifest.json", "old/report.html", "y/report.html"):
        assert browser.get(f"/evidence/{path}").status_code == 404, path
