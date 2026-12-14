"""Snapshots and compression (python/panel/core/speed.py).

The promise under test: a caller that did not ask for a recent answer always
gets a real one, and nobody gets the state from before an action.
"""

from __future__ import annotations

import gzip
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("flask")
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))

from flask import Flask, jsonify, request  # noqa: E402

from panel.core import speed  # noqa: E402

RECENT = {speed.STALE_HEADER: "1"}


@pytest.fixture
def lab():
    app = Flask(__name__)
    state = {"calls": 0, "status": 200, "gate": None}

    @app.get("/api/slow")
    def slow():
        """Docstring kept."""
        state["calls"] += 1
        n = state["calls"]
        if state["gate"] is not None and n > 1:
            state["gate"].wait(5)
        return jsonify(n=n, q=request.args.get("q")), state["status"]

    @app.post("/api/slow")
    def act():
        return jsonify(ok=True)

    @app.get("/big")
    def big():
        return jsonify(text="a" * 5000)

    state["snaps"] = speed.install_snapshots(app, {"/api/slow": (0.0, 60.0)})
    speed.install_compression(app)
    state["client"] = app.test_client()
    state["app"] = app
    return state


def _until(check):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.01)
    return False


def test_without_the_header_every_call_is_real(lab):
    assert [lab["client"].get("/api/slow").json["n"] for _ in range(3)] == [1, 2, 3]


def test_a_recent_answer_comes_at_once_and_is_renewed_behind_it(lab):
    c = lab["client"]
    assert c.get("/api/slow", headers=RECENT).json["n"] == 1
    lab["gate"] = threading.Event()
    got = c.get("/api/slow", headers=RECENT)
    assert got.json["n"] == 1
    assert "X-Snapshot-Age" in got.headers
    c.get("/api/slow", headers=RECENT)
    assert _until(lambda: lab["calls"] == 2)  # one renewal, not one per caller
    lab["gate"].set()
    assert _until(lambda: c.get("/api/slow", headers=RECENT).json["n"] >= 2)


def test_an_answer_past_its_age_is_not_shown(lab):
    c = lab["client"]
    c.get("/api/slow", headers=RECENT)
    lab["snaps"]._entries["/api/slow"]["at"] -= 61
    assert c.get("/api/slow", headers=RECENT).json["n"] == 2


def test_an_action_drops_the_answers_from_before_it(lab):
    c = lab["client"]
    c.get("/api/slow", headers=RECENT)
    c.post("/api/slow")
    assert c.get("/api/slow", headers=RECENT).json["n"] == 2


def test_a_check_that_began_before_an_action_is_not_kept(lab):
    c = lab["client"]
    c.get("/api/slow", headers=RECENT)
    lab["gate"] = threading.Event()
    c.get("/api/slow", headers=RECENT)
    assert _until(lambda: lab["calls"] == 2)
    c.post("/api/slow")
    lab["gate"].set()
    assert _until(lambda: not lab["snaps"]._refreshing)
    assert lab["snaps"]._entries == {}


def test_errors_are_not_remembered(lab):
    lab["status"] = 500
    c = lab["client"]
    assert c.get("/api/slow", headers=RECENT).status_code == 500
    lab["status"] = 200
    assert c.get("/api/slow", headers=RECENT).json["n"] == 2


def test_the_query_string_is_part_of_the_question(lab):
    c = lab["client"]
    assert c.get("/api/slow?q=a", headers=RECENT).json["q"] == "a"
    assert c.get("/api/slow?q=b", headers=RECENT).json["q"] == "b"


def test_every_listed_route_exists():
    from panel.app import create_app
    app = create_app()
    rules = {r.rule for r in app.url_map.iter_rules() if "GET" in r.methods}
    assert set(speed.ROUTES) <= rules
    assert set(speed.WARM) <= set(speed.ROUTES)


def test_large_answers_are_compressed_only_when_accepted(lab):
    c = lab["client"]
    packed = c.get("/big", headers={"Accept-Encoding": "gzip"})
    plain = c.get("/big")
    assert packed.headers["Content-Encoding"] == "gzip"
    assert gzip.decompress(packed.data) == plain.data
    assert int(packed.headers["Content-Length"]) == len(packed.data) < 500
    assert "Content-Encoding" not in plain.headers


def test_bundle_files_are_compressed_and_keep_their_cache_rule(tmp_path):
    import admin_server
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "x.css").write_text("a{color:red}" * 500)
    (tmp_path / "index.html").write_text("<html></html>")
    app = Flask(__name__, static_folder=None)
    speed.install_compression(app)
    admin_server._serve_spa(app, tmp_path)
    c = app.test_client()
    for _ in range(2):  # the second one comes from the compressed copy
        got = c.get("/assets/x.css", headers={"Accept-Encoding": "gzip"})
        assert gzip.decompress(got.data) == b"a{color:red}" * 500
        assert "immutable" in got.headers["Cache-Control"]
        assert got.mimetype == "text/css"
