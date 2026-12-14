"""The background search for blocked hashes (agent/sweep.py)."""
import hashlib
import os

from test_agent_response import reports
from test_agent_verdicts import key, lab  # noqa: F401  (fixtures)


def user_file(lab, tmp_path, name, content=b"not a program"):  # noqa: F811
    path = tmp_path / "Users" / "bob" / "Desktop" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path, hashlib.sha256(content).hexdigest()


def test_a_blocked_hash_is_found_anywhere_and_can_come_back(lab, tmp_path):  # noqa: F811
    path, sha = user_file(lab, tmp_path, "old tool.dat")
    other, _ = user_file(lab, tmp_path, "letter.txt", b"dear")
    lab.agent.scan_once()
    assert path.exists()                                # not in a watched folder
    lab.send(sha, "malicious")
    assert lab.agent.searcher.search()
    lab.agent.scan_once()
    assert not path.exists() and other.exists() and len(lab.blocked()) == 1
    assert reports(lab, "verdict_result")[-1]["outcome"] == "quarantined"
    assert lab.uploads() == 0                           # nothing was sent, only looked for
    lab.send(sha, "benign")
    lab.agent.scan_once()
    assert path.read_bytes() == b"not a program" and not lab.blocked()


def test_nothing_is_read_while_nothing_is_blocked(lab, tmp_path, monkeypatch):  # noqa: F811
    user_file(lab, tmp_path, "a.txt")
    monkeypatch.setattr(lab.agent.searcher, "hash", lambda *_: 1 / 0)
    assert lab.agent.searcher.search()
    assert lab.agent.searcher.finished_at() == 0


def test_the_second_search_reads_only_what_changed(lab, tmp_path, monkeypatch):  # noqa: F811
    path, _ = user_file(lab, tmp_path, "a.txt")
    lab.send("f" * 64, "malicious")
    lab.agent.searcher.search()
    real, opened = type(path).open, []
    monkeypatch.setattr(type(path), "open",
                        lambda self, *a, **k: opened.append(self.name) or real(self, *a, **k))
    lab.agent.searcher.search()
    assert opened == []
    path.write_bytes(b"changed now")
    opened.clear()
    lab.agent.searcher.search()
    assert opened == ["a.txt"]


def test_a_new_copy_in_a_watched_folder_is_blocked_on_sight(lab):  # noqa: F811
    content = b"echo harmless"
    lab.send(hashlib.sha256(content).hexdigest(), "malicious")
    path = lab.folder / "run.bat"
    path.write_bytes(content)
    os.utime(path, (1, 1))
    lab.agent.scan_once()
    assert not path.exists() and len(lab.blocked()) == 1


def test_large_files_and_the_quarantine_are_left_out(lab, tmp_path):  # noqa: F811
    path, sha = user_file(lab, tmp_path, "big.iso", b"x" * 100)
    lab.agent.searcher.max_bytes = 99
    lab.send(sha, "malicious")
    lab.agent.searcher.search()
    lab.agent.scan_once()
    assert path.exists()
