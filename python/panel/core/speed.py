"""Faster answers for the console's browser: snapshots and compression.

Two independent pieces, both installed by admin_server.py and not by
create_app(), so the API itself behaves the same with or without them.

Snapshots
    Several status pages wait on machines that may be off. A connection to a
    powered-off VM only ends when its timeout does, so a page polled every ten
    seconds could spend six of them waiting for an answer already known.

    A caller that says `X-Allow-Stale: 1` gets the last answer at once while a
    new one is collected in the background. The console sends that on timed
    polls and on a page's first draw, and leaves it out when the operator
    presses Refresh or when an action just finished. Without the header the
    route runs exactly as before.

    An answer is only ever served for `max_age` seconds, and any change made
    through the panel (a POST, PUT, PATCH or DELETE) drops every snapshot, so
    an action can never be followed by the state from before it.

Compression
    The stylesheet is 700 KB and the biggest JSON answers are over 100 KB; both
    shrink by a factor of five to nine.
"""

from __future__ import annotations

import functools
import gzip
import threading
import time

from flask import Response, request

STALE_HEADER = "X-Allow-Stale"

# path -> (seconds an answer counts as current, seconds it may still be shown)
ROUTES: dict[str, tuple[float, float]] = {
    "/api/overview": (4, 120),
    "/api/stats": (4, 120),
    "/api/system": (3, 60),
    "/api/docs": (60, 1800),
    "/api/netmap": (12, 300),
    "/api/utils": (25, 600),
    "/api/build": (10, 300),
    # Runs the analyzer three times per answer. The console asks again, without
    # the header, when a build finishes.
    "/api/build/inspect": (300, 3600),
    "/api/build/tests": (300, 3600),
    "/api/clamd/status": (8, 120),
    "/api/qiling/status": (8, 120),
    "/api/qiling/submit": (8, 120),
    "/api/threat-intelligence/listener": (5, 60),
    "/api/analysis/config": (30, 600),
}

# Collected once after start-up so the first visit is quick too. Only routes
# that read and probe: nothing here runs the analyzer.
WARM = ("/api/overview", "/api/stats", "/api/netmap", "/api/analysis/config",
        "/api/docs", "/api/utils", "/api/build", "/api/clamd/status",
        "/api/qiling/submit", "/api/qiling/status")

_MIN_GZIP = 1024
_COMPRESSIBLE = ("text/", "application/json", "application/javascript",
                 "image/svg+xml")


class Snapshots:
    """Last good answer per URL, with one background refresh at a time each."""

    def __init__(self, app) -> None:
        self.app = app
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}
        self._refreshing: set[str] = set()
        self._building: dict[str, threading.Lock] = {}
        self._generation = 0

    def clear(self) -> None:
        with self._lock:
            # A collection that started before the change must not be stored
            # after it, so each one remembers the generation it began in.
            self._generation += 1
            self._entries.clear()

    def _store(self, key: str, response: Response, generation: int) -> None:
        # An error is never remembered: the next caller should try again.
        if response.status_code != 200 or response.is_streamed:
            return
        entry = {"at": time.monotonic(), "body": response.get_data(),
                 "type": response.content_type,
                 "cache_control": response.headers.get("Cache-Control")}
        with self._lock:
            if generation == self._generation:
                self._entries[key] = entry

    def _build(self, key: str, view, kwargs: dict) -> Response:
        with self._lock:
            generation = self._generation
        response = self.app.make_response(view(**kwargs))
        self._store(key, response, generation)
        return response

    def _refresh(self, key: str, view, kwargs: dict) -> None:
        with self._lock:
            if key in self._refreshing:
                return
            self._refreshing.add(key)

        def run() -> None:
            try:
                with self.app.test_request_context(key):
                    self._build(key, view, kwargs)
            except Exception:  # noqa: BLE001 - the next caller reports it
                pass
            finally:
                with self._lock:
                    self._refreshing.discard(key)

        threading.Thread(target=run, name=f"snapshot {key}", daemon=True).start()

    def _served(self, key: str, max_age: float) -> tuple[Response, float] | None:
        with self._lock:
            entry = self._entries.get(key)
        if entry is None:
            return None
        age = time.monotonic() - entry["at"]
        if age > max_age:
            return None
        response = Response(entry["body"], content_type=entry["type"])
        if entry["cache_control"]:
            response.headers["Cache-Control"] = entry["cache_control"]
        response.headers["X-Snapshot-Age"] = f"{age:.1f}"
        return response, age

    def wrap(self, view, ttl: float, max_age: float):
        @functools.wraps(view)
        def snapshotted(**kwargs):
            key = request.full_path.rstrip("?")
            if request.method != "GET":
                return view(**kwargs)
            if request.headers.get(STALE_HEADER) != "1":
                return self._build(key, view, kwargs)
            hit = self._served(key, max_age)
            if hit is None:
                # Two pages opening together share one collection.
                with self._lock:
                    gate = self._building.setdefault(key, threading.Lock())
                with gate:
                    hit = self._served(key, max_age)
                    if hit is None:
                        return self._build(key, view, kwargs)
            response, age = hit
            if age > ttl:
                self._refresh(key, view, kwargs)
            return response
        return snapshotted


def install_snapshots(app, routes: dict | None = None) -> Snapshots:
    snaps = Snapshots(app)
    wanted = ROUTES if routes is None else routes
    for rule in app.url_map.iter_rules():
        timing = wanted.get(rule.rule)
        if timing and "GET" in (rule.methods or ()):
            app.view_functions[rule.endpoint] = snaps.wrap(
                app.view_functions[rule.endpoint], *timing)

    @app.after_request
    def _drop_snapshots(response):
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            snaps.clear()
        return response

    return snaps


def warm(app, paths=WARM) -> threading.Thread:
    """Collect the common pages' answers in the background after start-up."""
    def run() -> None:
        for path in paths:
            endpoint = next((r.endpoint for r in app.url_map.iter_rules()
                             if r.rule == path and "GET" in (r.methods or ())), None)
            if endpoint is None:
                continue
            try:
                with app.test_request_context(path, headers={STALE_HEADER: "1"}):
                    app.view_functions[endpoint]()
            except Exception:  # noqa: BLE001 - only a head start
                pass

    thread = threading.Thread(target=run, name="snapshot warm-up", daemon=True)
    thread.start()
    return thread


def install_compression(app) -> None:
    # Built assets have a content hash in their name, so one compressed copy
    # per file stays right for as long as the process lives.
    assets: dict[str, bytes] = {}

    @app.after_request
    def _gzip(response):
        kind = response.mimetype or ""
        if (response.status_code != 200 or response.headers.get("Content-Encoding")
                or not kind.startswith(_COMPRESSIBLE)):
            return response
        response.vary.add("Accept-Encoding")
        if ("gzip" not in request.accept_encodings or request.method != "GET"
                or response.headers.get("Content-Disposition", "").startswith("attachment")):
            return response
        asset = request.path.startswith("/assets/") and "immutable" in (
            response.headers.get("Cache-Control") or "")
        packed = assets.get(request.path) if asset else None
        if packed is None:
            if response.direct_passthrough:
                # A file being streamed from disk; only the bundle is worth
                # reading into memory.
                if not asset:
                    return response
                response.direct_passthrough = False
            elif response.is_streamed:
                return response
            body = response.get_data()
            if len(body) < _MIN_GZIP:
                return response
            packed = gzip.compress(body, 9 if asset else 5, mtime=0)
            if asset:
                assets[request.path] = packed
        else:
            response.direct_passthrough = False
        response.set_data(packed)
        response.headers["Content-Encoding"] = "gzip"
        # The validator describes the uncompressed file.
        response.headers.pop("ETag", None)
        return response
