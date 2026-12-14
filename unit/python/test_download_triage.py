"""Downloads detection: folder discovery, scoring, delivery and quarantine."""
from __future__ import annotations

import json
import logging
import os
import sys
import time
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "agent"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import download_triage as triage  # noqa: E402
import endpoint_agent  # noqa: E402
from endpoint_agent import EndpointAgent, resolve_watch_patterns  # noqa: E402
from test_endpoint_agent import FakeProducer, _pe_bytes  # noqa: E402

NTFS = pytest.mark.skipif(os.name != "nt", reason="alternate data streams need NTFS")


def rules(assessment):
    return {item["rule"] for item in assessment.reasons}


class BrokenProducer(FakeProducer):
    """Accepts messages, then reports that nothing was delivered."""

    def __init__(self):
        super().__init__()
        self.online = False
        self.purged = 0

    def flush(self, _timeout):
        return 0 if self.online else 3

    def purge(self, **_kwargs):
        self.purged += 1


@pytest.fixture
def records(monkeypatch):
    seen = []

    class Sink(logging.Handler):
        def emit(self, record):
            seen.append(json.loads(record.getMessage()))

    sink = Sink()
    endpoint_agent.DETECTIONS.addHandler(sink)
    endpoint_agent.DETECTIONS.setLevel(logging.INFO)
    monkeypatch.setattr(endpoint_agent, "notify_user", lambda *_a: False)
    yield seen
    endpoint_agent.DETECTIONS.removeHandler(sink)


@pytest.fixture
def make_agent(tmp_path, monkeypatch):
    agents = []
    downloads = tmp_path / "alice" / "Downloads"
    downloads.mkdir(parents=True)
    public = tmp_path / "public"
    public.mkdir()
    # Never let a test scan (and quarantine from) the developer's real folder.
    monkeypatch.setattr(triage, "downloads_dirs", lambda: [downloads])

    def build(producer, **extra):
        config = {
            "watch_dirs": [str(public)],
            "stable_seconds": 0,
            "kafka": {"topic": "t"},
            "downloads": {"enabled": True},
            "quarantine": {"dir": str(tmp_path / "q")},
        }
        config.update(extra)
        agent = EndpointAgent(config, producer, tmp_path / "state.sqlite3")
        agents.append(agent)
        return agent

    build.downloads = downloads
    build.quarantine = tmp_path / "q"
    yield build
    for agent in agents:
        agent.close()


def starts(producer):
    return [m[2] for m in producer.messages if m[2]["event"] == "sample_start"]


# --- folders ---------------------------------------------------------------


def test_userprofile_means_every_user_when_running_as_system(tmp_path, monkeypatch):
    for name in ("alice", "bob"):
        (tmp_path / name / "Downloads").mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", r"C:\Windows\System32\config\systemprofile")
    monkeypatch.setattr(triage, "user_profiles", lambda: [
        ("S-1-5-21-1", tmp_path / "alice"), ("S-1-5-21-2", tmp_path / "bob")])
    found = resolve_watch_patterns([r"%USERPROFILE%\Downloads"])
    assert [p.parent.name for p in found] == ["alice", "bob"]


def test_userprofile_stays_the_own_profile_for_a_person(tmp_path, monkeypatch):
    (tmp_path / "Downloads").mkdir()
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert resolve_watch_patterns([r"%USERPROFILE%\Downloads"]) == [tmp_path / "Downloads"]


def test_relocated_downloads_are_watched_next_to_the_default(tmp_path, monkeypatch):
    moved = tmp_path / "D" / "dl"
    moved.mkdir(parents=True)
    default = tmp_path / "alice" / "Downloads"
    default.mkdir(parents=True)
    monkeypatch.setattr(triage, "user_profiles",
                        lambda: [("S-1-5-21-1", tmp_path / "alice")])
    monkeypatch.setattr(triage, "_relocated_downloads", lambda *_a: moved)
    assert set(triage.downloads_dirs()) == {moved, default}


# --- scoring ---------------------------------------------------------------


@pytest.mark.parametrize("name, rule", [
    ("invoice.pdf.exe", "double_extension"),
    ("photo.jpg          .scr", "padded_name"),
    ("invoice_\u202efdp.exe", "bidi_name"),
])
def test_disguised_names(name, rule):
    assert triage.disguised_name(name)[0] == rule


@pytest.mark.parametrize("name", [
    "ChromeSetup (1).exe", "report.pdf", "node-v20.1.0.msi", "archive.tar.gz",
    "my notes.txt"])
def test_ordinary_names_are_not_disguised(name):
    assert triage.disguised_name(name) is None


def test_executable_disguised_as_a_document(tmp_path):
    path = tmp_path / "cv.pdf"
    path.write_bytes(_pe_bytes())
    result = triage.assess(path, is_pe=True, lief=endpoint_agent.lief)
    assert {"disguised_executable", "unsigned"} <= rules(result)
    assert result.level == "high"


@NTFS
def test_origin_is_read_and_stripped_of_secrets(tmp_path):
    path = tmp_path / "a.exe"
    path.write_bytes(b"x")
    with open(f"{path}:Zone.Identifier", "w") as stream:
        stream.write("[ZoneTransfer]\nZoneId=3\n"
                     "HostUrl=http://bob:pw@203.0.113.7:8080/a.exe?token=SECRET\n")
    result = triage.assess(path, is_pe=False)
    assert result.origin == {"zone": 3, "url": "http://203.0.113.7:8080/a.exe"}
    assert {"from_internet", "cleartext_origin", "ip_origin"} <= rules(result)


def test_script_and_utf16_shortcut_content(tmp_path):
    script = tmp_path / "update.ps1"
    script.write_text("powershell -w hidden -enc " + "QUJD" * 8, encoding="utf-16")
    assert {"encoded_command", "hidden_execution"} <= rules(triage.assess(script, False))
    link = tmp_path / "doc.lnk"
    link.write_bytes(b"L\0\0\0" + "C:\\Windows\\System32\\mshta.exe".encode("utf-16-le"))
    assert "shortcut_to_interpreter" in rules(triage.assess(link, False))


def test_zip_is_listed_not_extracted(tmp_path):
    bad = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad, "w") as archive:
        archive.writestr("docs/invoice.pdf.js", "x")
    assert "archive_disguised_program" in rules(triage.assess(bad, False))
    good = tmp_path / "good.zip"
    with zipfile.ZipFile(good, "w") as archive:
        archive.writestr("photo.jpg", "x")
    assert triage.assess(good, False).score == 0
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"PK not a zip")
    assert triage.assess(broken, False).score == 0


# --- agent behaviour -------------------------------------------------------


def test_user_download_is_published_scored_and_quarantined(make_agent, records):
    producer = FakeProducer()
    agent = make_agent(producer)
    sample = make_agent.downloads / "invoice.pdf.exe"
    sample.write_bytes(_pe_bytes())
    agent.scan_once()
    assert not sample.exists()
    assert len(list(make_agent.quarantine.iterdir())) == 1
    assert starts(producer)[0]["assessment"]["risk_level"] == "high"
    assert records[0]["event"] == "sample_detected"
    assert "double_extension" in {item["rule"] for item in records[0]["reasons"]}


def test_second_copy_is_blocked_without_a_second_upload(make_agent, records):
    producer = FakeProducer()
    agent = make_agent(producer)
    (make_agent.downloads / "a.exe").write_bytes(_pe_bytes())
    agent.scan_once()
    again = make_agent.downloads / "b.exe"
    again.write_bytes(_pe_bytes())
    agent.scan_once()
    assert not again.exists()
    assert len(starts(producer)) == 1
    assert records[-1]["repeat"] is True


def test_outage_keeps_the_sample_and_retries_it(make_agent, records):
    producer = BrokenProducer()
    agent = make_agent(producer)
    sample = make_agent.downloads / "a.exe"
    sample.write_bytes(_pe_bytes())
    agent.scan_once()
    assert sample.exists() and producer.purged == 1
    producer.online = True
    agent.scan_once()
    assert not sample.exists()
    assert len(starts(producer)) == 2
    assert len(records) == 1, "one detection, however many retries"


def test_one_rejected_sample_does_not_hold_back_the_others(make_agent, records):
    class Picky(FakeProducer):
        def __init__(self):
            super().__init__()
            self.names = {}

        def produce(self, topic, key, value, callback):
            message = json.loads(value)
            if message["event"] == "sample_start":
                self.names[key] = message["file_name"]
            self.messages.append((topic, key, message))
            callback("too large" if self.names[key] == "bad.exe" else None, None)

    agent = make_agent(Picky())
    good, bad = make_agent.downloads / "good.exe", make_agent.downloads / "bad.exe"
    good.write_bytes(_pe_bytes(b"good"))
    bad.write_bytes(_pe_bytes(b"bad"))
    agent.scan_once()
    assert not good.exists() and bad.exists()


def test_sample_in_use_is_quarantined_later(make_agent, records, monkeypatch):
    agent = make_agent(FakeProducer())
    sample = make_agent.downloads / "a.exe"
    sample.write_bytes(_pe_bytes())
    real = endpoint_agent.quarantine_file
    monkeypatch.setattr(endpoint_agent, "quarantine_file", lambda *_a: None)
    agent.scan_once()
    assert sample.exists()
    monkeypatch.setattr(endpoint_agent, "quarantine_file", real)
    agent.scan_once()
    assert not sample.exists()


def test_unfinished_download_waits_but_not_forever(make_agent, records):
    producer = FakeProducer()
    agent = make_agent(producer)
    partial = make_agent.downloads / "setup.exe.crdownload"
    partial.write_bytes(_pe_bytes())
    agent.scan_once()
    assert producer.messages == []
    old = time.time() - 600
    os.utime(partial, (old, old))
    agent.scan_once()
    assert len(starts(producer)) == 1


def test_risky_script_alerts_once_and_never_leaves_the_machine(make_agent, records):
    producer = FakeProducer()
    agent = make_agent(producer)
    script = make_agent.downloads / "invoice.pdf.js"
    script.write_text("new ActiveXObject('WScript.Shell')")
    (make_agent.downloads / "notes.txt").write_text("hello")
    agent.scan_once()
    agent.scan_once()
    assert [r["event"] for r in records] == ["download_alert"]
    assert producer.messages == [] and script.exists()


def test_quarantine_threshold_and_no_rescan_loop(make_agent, records):
    agent = make_agent(FakeProducer(), quarantine={
        "dir": str(make_agent.downloads / "q"), "min_score": 30})
    plain = make_agent.downloads / "tool.exe"
    plain.write_bytes(_pe_bytes(b"plain"))          # unsigned only: 20
    risky = make_agent.downloads / "cv.pdf.exe"
    risky.write_bytes(_pe_bytes(b"risky"))
    agent.scan_once()
    agent.scan_once()
    assert plain.exists() and not risky.exists()
    assert len(records) == 2, "quarantine inside Downloads must not be rescanned"


# --- files that are not programs (downloads.send_files) ---------------------

PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 40 + b"IEND\xaeB`\x82"


@pytest.mark.parametrize("name, content, rule", [
    ("a.png", PNG, None),
    ("a.png", PNG + b"PK\x03\x04rest", "picture_with_payload"),
    ("a.png", PNG + _pe_bytes(b"x"), "picture_with_payload"),
    ("a.jpg", b"\xff\xd8\xff\xe0" + b"1" * 30 + b"\xff\xd9", None),
    ("a.jpg", b"\xff\xd8\xff\xe0\xff\xd9" + _pe_bytes(b"\xff\xd9"), "picture_with_payload"),
    ("a.jpg", b"RIFF1234WEBP", None),
    ("a.jpg", b"<script>alert(1)</script>", "not_a_picture"),
])
def test_pictures_that_carry_something(tmp_path, name, content, rule):
    path = tmp_path / name
    path.write_bytes(content)
    found = triage.assess(path, is_pe=False)
    assert [r["rule"] for r in found.reasons] == ([rule] if rule else [])
    assert triage.worth_sending(path, found) is bool(rule)


def test_private_files_stay_and_scripts_go(tmp_path):
    letters, tools = tmp_path / "letters.zip", tmp_path / "tools.zip"
    with zipfile.ZipFile(letters, "w") as archive:
        archive.writestr("letter.docx", "x")
    with zipfile.ZipFile(tools, "w") as archive:
        archive.writestr("setup.exe", "x")
    (tmp_path / "a.bat").write_text("echo")
    assert [triage.worth_sending(p, triage.assess(p, is_pe=False))
            for p in (letters, tools, tmp_path / "a.bat")] == [False, True, True]


def test_other_files_are_sent_once_and_only_bad_ones_are_moved(make_agent, records):
    producer = FakeProducer()
    agent = make_agent(producer, downloads={"enabled": True, "send_files": True})
    plain = make_agent.downloads / "build.bat"
    plain.write_text("echo hello")
    bad = make_agent.downloads / "invoice.pdf.js"
    bad.write_text("new ActiveXObject('WScript.Shell')")
    photo = make_agent.downloads / "holiday.png"
    photo.write_bytes(PNG)
    for _ in range(3):
        agent.scan_once()
    sent = {m[2]["file_name"] for m in producer.messages if m[2]["event"] == "sample_start"}
    assert sent == {"build.bat", "invoice.pdf.js"}
    assert len([m for m in producer.messages if m[2]["event"] == "sample_start"]) == 2
    assert plain.exists() and photo.exists() and not bad.exists()
