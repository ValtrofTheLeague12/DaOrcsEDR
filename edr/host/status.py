"""Read-only view of the queue and the finished runs, for the list command and the console."""
import json
from pathlib import Path

from .results import REPORT, RESULTS
from .runlock import RunLock
from .threat import assess


def _load(path):
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def record_path(inbox_dir, sha256):
    return Path(inbox_dir) / (sha256 + ".json")


def sample_path(inbox_dir, sha256):
    return Path(inbox_dir) / (sha256 + ".bin")


def queue(inbox_dir):
    """Every received sample, newest first."""
    records = []
    for path in Path(inbox_dir).glob("*.json"):
        record = _load(path)
        if record and record.get("sha256") == path.stem:
            records.append(record)
    return sorted(records, key=lambda r: r.get("received_at") or 0, reverse=True)


def _score(scores, kind):
    part = scores.get(kind) or {}
    extra = {"signals": [{k: s.get(k) for k in ("rule", "description", "points")}
                         for s in part.get("signals") or []]} if kind == "dynamic" else {
        "status": part.get("status"), "emulation": part.get("emulation")}
    return extra | {"score": part.get("score"), "label": part.get("verdict" if kind == "static" else "label"),
            "reason": part.get("reason") or part.get("error") or part.get("warning"),
            "signature": part.get("signature") if kind == "static" else None,
            "findings": part.get("findings") if kind == "static" else None,
            "file_checks": part.get("file_checks") if kind == "static" else None,
            "threat_intel": part.get("threat_intel") if kind == "static" else None}


def evidence(runs, sha256):
    """The newest result of each kind for one file, from the analyses that finished."""
    mine = [r["scores"] for r in runs
            if r["sha256"] == sha256 and r["status"] in ("complete", "awaiting_approval")]

    def newest(test):
        return next((s for s in mine if test(s)), None) or {"static": {}, "dynamic": {}}
    return {
        "model": newest(lambda s: s["static"].get("label"))["static"].get("label"),
        "signature": newest(lambda s: s["static"].get("signature"))["static"].get("signature") or {},
        "intel": newest(lambda s: (s["static"].get("threat_intel") or {}).get("status") == "complete"
                        )["static"].get("threat_intel") or {},
        "sandbox": (ran := newest(lambda s: s["dynamic"].get("score") is not None)["dynamic"]).get("score"),
        # A run with a warning (nothing started, sensors lost) proves nothing good.
        "sandbox_reliable": ran.get("score") is not None and not ran.get("reason"),
    }


def threat(runs, sha256):
    """The overall level of one file: its newest static result with its newest sandbox result."""
    mine = [r["scores"] for r in runs
            if r["sha256"] == sha256 and r["status"] in ("complete", "awaiting_approval")]
    if not mine:
        return None
    still = next((s["static"] for s in mine if s["static"].get("status") == "complete"), mine[0]["static"])
    ran = next((s["dynamic"] for s in mine if s["dynamic"].get("score") is not None), mine[0]["dynamic"])
    return assess({"static": {**still, "verdict": still.get("label")},
                   "dynamic": {**ran, "warning": ran.get("reason")}})


def runs(evidence_dir):
    """Every analysis, newest first. One that stopped without finishing says so."""
    root, found = Path(evidence_dir), []
    busy = RunLock(root).held_by_someone()
    for folder in root.iterdir() if root.is_dir() else ():
        if not folder.is_dir():
            continue
        run, intake = _load(folder / "run.json"), _load(folder / "intake.json") or {}
        if run is None and not intake:
            continue
        results = folder / RESULTS
        run = run or {"status": "interrupted"}
        scores = _load(results / "scores.json") or run.get("scores") or {}
        status = run.get("status")
        if status == "running" and not busy:
            status = "interrupted"
        elif status == "complete" and run.get("error"):
            status = "failed"                       # runs made before "failed" existed
        sample = run.get("sample") or {}
        timeline = run.get("timeline") or []
        found.append({
            "id": folder.name,
            "file_name": (run.get("intake") or intake).get("file_name")
            or sample.get("guest_name") or sample.get("name") or folder.name,
            "sha256": sample.get("sha256") or intake.get("sha256"),
            "started_at": timeline[0].get("ts_utc") if timeline else None,
            "modified_at": folder.stat().st_mtime,
            "status": status, "error": run.get("error"),
            "dynamic": bool(run.get("detonation_approved")),
            "internet": run.get("internet"),
            "scores": {kind: _score(scores, kind) for kind in ("static", "dynamic")},
            "files": sorted(p.name for p in results.iterdir() if p.is_file()) if results.is_dir() else [],
            "report": (results / REPORT).is_file(),
        })
    return sorted(found, key=lambda r: (r["started_at"] or "", r["modified_at"]), reverse=True)
