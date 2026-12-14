"""The EDR settings form edits edr/config.yaml without disturbing the rest of it."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "python"))

from panel.host import edr_settings as settings  # noqa: E402


@pytest.fixture()
def path(tmp_path):
    return Path(shutil.copy(REPO / "edr" / "config.yaml", tmp_path / "config.yaml"))


def values(path):
    return {o["key"]: o["value"] for g in settings.snapshot(path)["groups"] for o in g["options"]}


def changed_lines(before, after):
    return [(a, b) for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b]


def test_one_change_touches_one_line_and_keeps_its_comment(path):
    before = path.read_text(encoding="utf-8")
    settings.write(path, {"internet": not values(path)["internet"]})
    (old, new), = changed_lines(before, path.read_text(encoding="utf-8"))
    assert old.index("#") == new.index("#") and old.split("#")[1] == new.split("#")[1]


def test_every_option_can_be_written_and_read_back(path):
    patch = {}
    for key, option in settings.OPTIONS.items():
        current = values(path)[key]
        patch[key] = (not current if option["type"] == "switch" else option["min"]
                      if option["type"] == "number" else ["Ünal: \"A\" # 1", "B, Inc."]
                      if option["type"] == "list" else "10.0.0.1:9093")
    original = yaml.safe_load(path.read_text(encoding="utf-8"))
    result = settings.write(path, patch)
    assert values(path) == patch and result["restart_receiver"] is True
    saved = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert saved["intake"]["max_sample_bytes"] == saved["static_analysis"]["max_bytes"] == 1024 * 1024
    assert saved["agent"] == original["agent"] and saved["gateway"] == original["gateway"]


def test_a_list_written_by_hand_is_replaced_cleanly(path):
    text = path.read_text(encoding="utf-8")
    start = text.index("  trusted_publishers:")
    rest = text[text.index("\n\n", start):]
    path.write_text(text[:start] + "  trusted_publishers:\n    - Old\n    - Older   # why\n"
                    "  # a comment that must stay" + rest, encoding="utf-8")
    settings.write(path, {"trusted_publishers": [" New ", "new", "Other"]})
    assert values(path)["trusted_publishers"] in (["New", "Other"], ["new", "Other"])
    assert "# a comment that must stay" in path.read_text(encoding="utf-8")
    for bad in ("x", [1], [""], ["a\nb"], ["a"] * 101):
        with pytest.raises(settings.SettingsError):
            settings.write(path, {"trusted_publishers": bad})


def test_a_missing_option_is_added_to_its_section(path):
    text = "".join(line for line in path.read_text(encoding="utf-8").splitlines(True)
                   if not line.startswith("  internet:"))
    path.write_text(text, encoding="utf-8")
    assert values(path)["internet"] is False
    settings.write(path, {"internet": True})
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["run"]["internet"] is True


@pytest.mark.parametrize("patch", [
    {}, [], {"private_key": "x"}, {"duration": 5}, {"duration": "60"}, {"duration": True},
    {"internet": "yes"}, {"broker": "host"}, {"broker": "a:1\nevil: 1"}, {"broker": "a:99999"},
    {"internet": True, "duration": 99999},
])
def test_a_refused_change_writes_nothing(path, patch):
    before = path.read_bytes()
    with pytest.raises(settings.SettingsError):
        settings.write(path, patch)
    assert path.read_bytes() == before


def test_windows_line_endings_survive(path):
    path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    settings.write(path, {"duration": 90})
    raw = path.read_bytes()
    assert raw.count(b"\n") == raw.count(b"\r\n") and values(path)["duration"] == 90
