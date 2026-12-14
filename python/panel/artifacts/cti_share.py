"""Put one finished EDR analysis on the CTI server, and take it off again.

The CTI server (``stix-server``) lists the bundles in ``exported_evidence`` from
``artifact_catalog.json``, which it reads on every request. This writes one
bundle and one row in the same format as ``host_server.py``, so nothing has to
be regenerated or restarted.

Everything stays on this PC. Running ``host_server.py`` instead would also try to
publish a MEGA link for every bundle, and sandbox evidence must not leave like
that. The program itself and the files it left behind are never included.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from . import cti_server

ORIGIN = "edr"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._()-]{0,150}")
# Only what the EDR's own reports consist of. A results folder holds nothing
# else, and a program that ever ended up in one must not be handed out.
_KINDS = {".html", ".json", ".csv", ".png", ".jpg", ".webm", ".pcap"}
_VIEW = {".html", ".csv", ".png", ".jpg", ".webm"}
_lock = threading.Lock()


class ShareError(Exception):
    """A reason the analysis cannot be put on the server."""


def _catalog_path(repo: Path) -> Path:
    return repo / "stix-server" / "artifact_catalog.json"


def _catalog(repo: Path) -> list:
    try:
        rows = json.loads(_catalog_path(repo).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        raise ShareError(f"the CTI server's catalog cannot be read: {exc}") from exc
    if not isinstance(rows, list):
        raise ShareError("the CTI server's catalog is damaged")
    return rows


def _save(repo: Path, rows: list) -> None:
    path = _catalog_path(repo)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, path)


def _bundle(repo: Path, name: str) -> Path:
    if not _NAME.fullmatch(name):
        raise ShareError("this analysis has a name the CTI server cannot use")
    return repo / "stix-server" / "exported_evidence" / f"{name}_artifact"


def _ours(bundle: Path) -> bool:
    try:
        return json.loads((bundle / "manifest.json").read_text(encoding="utf-8")).get("origin") == ORIGIN
    except (OSError, ValueError, AttributeError):
        return False


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB"):
        if value < 1024:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def shared(repo: Path) -> dict:
    """Which analyses are on the server, with their page. Never raises."""
    try:
        rows = _catalog(repo)
    except ShareError:
        return {"url": None, "runs": {}}
    state = cti_server.read(repo)
    host = {"0.0.0.0": "127.0.0.1", "::": "[::1]"}.get(state["ip"], state["ip"])
    url = None if state["error"] else f"http://{host}:{state['port']}"
    return {"url": url, "runs": {
        row["sample_name"]: f"{url}{row.get('artifacts_url')}" if url else None
        for row in rows if isinstance(row, dict) and row.get("edr") and row.get("sample_name")}}


def share(repo: Path, name: str, results: Path, summary: dict) -> dict:
    """``summary`` is shown on the server's page: file, scores, findings, decision."""
    bundle = _bundle(repo, name)
    files = sorted(p for p in results.iterdir() if p.is_file() and p.suffix.lower() in _KINDS) \
        if results.is_dir() else []
    if not files:
        raise ShareError("this analysis has no results to share")
    with _lock:
        rows = _catalog(repo)
        if bundle.exists() and not _ours(bundle):
            raise ShareError("the CTI server already has another artifact with this name")
        temp = bundle.with_name(bundle.name + ".tmp")
        shutil.rmtree(temp, ignore_errors=True)
        temp.mkdir(parents=True)
        try:
            archive = temp / f"{name}_evidence.tar.gz"
            listed = []
            with tarfile.open(archive, "w:gz") as tar:
                for path in files:
                    data = path.read_bytes()
                    entry = tarfile.TarInfo(f"{name}/{path.name}")
                    entry.size, entry.mtime = len(data), int(path.stat().st_mtime)
                    tar.addfile(entry, io.BytesIO(data))
                    listed.append({"path": path.name, "size": len(data),
                                   "hash": hashlib.sha256(data).hexdigest()})
            # Readable on the server's own pages, without unpacking. Not the packets: they
            # are only useful in Wireshark.
            (temp / "view").mkdir()
            for path in files:
                if path.suffix.lower() in _VIEW:
                    shutil.copyfile(path, temp / "view" / path.name)
            summary = {**summary, "view": sorted(p.name for p in (temp / "view").iterdir())}
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            now = datetime.now(timezone.utc)
            manifest = {
                "artifact": name, "origin": ORIGIN,
                "generated_at": now.astimezone().isoformat(timespec="seconds"),
                "generated_at_utc": now.isoformat(timespec="seconds"),
                "archive": archive.name, "archive_sha256": digest,
                "archive_bytes": archive.stat().st_size, "file_count": len(listed),
                "files": listed, "edr": summary,
            }
            (temp / "manifest.json").write_text(
                json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
            shutil.rmtree(bundle, ignore_errors=True)
            os.replace(temp, bundle)
        finally:
            shutil.rmtree(temp, ignore_errors=True)
        size = manifest["archive_bytes"]
        row = {
            "sample_name": name, "bundle_name": bundle.name, "sha256": digest,
            "submitted_at": manifest["generated_at"], "file_count": len(listed),
            "encrypted": False, "mega_link": "", "hash_verified": True,
            "archive_bytes": size, "archive_size_human": _human(size),
            "source_bytes": sum(f["size"] for f in listed),
            "sample_size": summary.get("file_size"),
            "sample_size_human": _human(summary["file_size"]) if summary.get("file_size") else "",
            "sections": [], "asm": "", "asm_truncated": False,
            "artifacts_url": f"/artifact/{quote(name)}", "download_url": f"/download/{quote(name)}",
            "edr": summary,
        }
        _save(repo, [r for r in rows if not (isinstance(r, dict) and r.get("sample_name") == name)]
              + [row])
    return {"ok": True, "url": shared(repo)["runs"].get(name)}


def unshare(repo: Path, name: str) -> dict:
    """Take it off the server. The analysis itself stays in the EDR."""
    bundle = _bundle(repo, name)
    with _lock:
        rows = _catalog(repo)
        if bundle.exists() and not _ours(bundle):
            raise ShareError("that artifact was not put there by the EDR")
        _save(repo, [r for r in rows if not (
            isinstance(r, dict) and r.get("sample_name") == name and r.get("edr"))])
        shutil.rmtree(bundle, ignore_errors=True)
    return {"ok": True}
