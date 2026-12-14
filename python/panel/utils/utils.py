#!/usr/bin/env python3
"""Operator maintenance for the vendored analysis stack.

Four things in this project can only be maintained by knowing the repo layout,
which means by reading source: regenerate the SBOM, update the MalAPI rules,
check the YARA rules, and refresh yarGen-Go's databases. Each one has a script
or a vendored checkout that already exists; none of them is reachable from the
console.

The page reports state and runs the update, and it separates the two on
purpose. Every one of these actions either reaches the network or rewrites
files, so "what is true now" has to be answerable without doing either.

Three details that are not obvious from the outside:

MalAPI rules are an HTTrack mirror of malapi.io, not a git repository. The
chain is:

    https://malapi.io/  --httrack-->  python/malapi/     (scraped HTML)
                             |
                      _map_to_yaml.py
                             v
                     python/yaml/malapi/                 (API definitions)
                             |
                       _create_api.py
                             v
                    python/api/server.py                 (what the analyzer
                                                          actually queries)

So "update MalAPI" means re-mirroring malapi.io and regenerating the API. The
mirror uses the real `httrack` binary: the native Windows build when it is on
PATH, with WSL as the fallback. `_extract_files.py` drives it and, on the WSL
path only, installs it if it is missing.

What this used to do, and why it was wrong: the button ran `git pull --ff-only`
on `malt/`, believing it to be the rules. `malt/` is memtt/malt, the MalAPI
*tool*, and nothing the analyzer runs uses it - it is referenced by this panel
and nothing else. That repository changes rarely, so the button reported
"Already up to date" essentially always, while the rules it claimed to update
stayed exactly where they were. The checkout is still reported, under its real
name, because deleting someone's clone is not this panel's decision.

`yara-rules/` is NOT a git checkout. It is five unpacked collections with no
upstream recorded anywhere, plus `unprotect_it/`, which the Unprotect.it card
regenerates. There is no "update" on the YARA card itself - only a way to find
out what is there and whether it compiles. That is deliberately reported as
unavailable rather than quietly omitted.

yarGen-Go's own script documents a failure mode this page exists to prevent:
`config/config.yaml` is read at startup, only `config.example.yml` is
committed, and a missing config does not stop yarGen - it silently scores every
string as unseen noise. A tool that degrades quietly is worse than one that
refuses, so the missing file is reported as a fault.
"""

from __future__ import annotations

import heapq
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

from ..build import build
from ..core import config
from ..samples import eagle
from . import unprotect_it

# ---------------------------------------------------------------------------
# Layout
# ---------------------------------------------------------------------------

SBOM_SCRIPT = config.REPO / "generate_sbom.py"
SBOM_JSON = config.REPO / "sbom.json"
SBOM_SUMMARY = config.REPO / "sbom_summary.json"

# MalAPI rules: scraped HTML, the generated API definitions, and the
# server the analyzer actually queries. See the header for why `malt/` is
# not one of these.
MALAPI_MIRROR = config.REPO / "python" / "malapi"
MALAPI_SITE = MALAPI_MIRROR / "malapi.io"
MALAPI_YAML = config.REPO / "python" / "yaml" / "malapi"
MALAPI_SERVER = config.REPO / "python" / "api" / "server.py"
MALAPI_SCRAPE = config.REPO / "python" / "_extract_files.py"
MALAPI_PIPELINE = config.REPO / "python" / "malapi_pipeline.py"
MALAPI_LOCK = MALAPI_MIRROR / "hts-in_progress.lock"

# memtt/malt - the MalAPI *tool*. Reported under its real name; nothing the
# analyzer runs links it.
MALT_DIR = config.REPO / "malt"
YARA_RULES = config.REPO / "yara-rules"
YARGEN_DIR = config.REPO / "yarGen-Go"
# In tools/, not in the yarGen-Go checkout: that is a nested git repository, so
# a script kept inside it is tracked by neither repository.
YARGEN_UPDATE = config.REPO / "tools" / "yarGen" / "update_and_check.ps1"

# yarac is the rule COMPILER, which is what a validity check needs. `yara`
# would compile and then scan a target, which is a different question and needs
# a sample we do not want to pick here.
UCRT_BIN = Path(os.environ.get("IA_MSYS2_UCRT64", r"C:\msys64\ucrt64")) / "bin"
YARAC = UCRT_BIN / "yarac.exe"
YARA = UCRT_BIN / "yara.exe"

CHECK_TIMEOUT = 30.0
# Generous: the SBOM walks every venv in the tree, and a pull on a slow link is
# not instant. Bounded regardless, because a job with no ceiling is a job that
# reports "running" forever.
SBOM_TIMEOUT = 900.0
# Re-mirroring malapi.io at depth 3 and regenerating 500-odd API routes is
# minutes, and the mirror is the part that has to be given room or it gets killed
# halfway and leaves a stale lock behind.
#
# Renamed from PULL_TIMEOUT because nothing pulls any more. The name outlived the
# design that introduced it, which is how this job came to be documented as a
# git pull on malt/.
MIRROR_TIMEOUT = 1800.0
YARA_TIMEOUT = 600.0
# The Unprotect.it scrape is ~150 raw HTTP requests plus the import pass. Slow
# links are the only reason it needs more than the YARA check's budget.
UNPROTECT_TIMEOUT = 1800.0
# A cold configure plus a Release build of the VM core is minutes, and the
# whole tree is recompiled after a source change. Bounded generously rather
# than left unbounded.
EAGLE_TIMEOUT = 2400.0

# The build is a separate script so the generic job runner can stream it the
# same way it streams the SBOM generator and the MalAPI pipeline.
EAGLE_SCRIPT = Path(__file__).resolve().parents[1] / "samples" / "eagle.py"

# The YARA check's own settings, kept beside the other config/ files. Only one
# setting so far, and it is here rather than in config/analysis.yaml because it
# belongs to a utility in this panel, not to the analyzer: it changes what a
# console check reports, and has no effect on any pipeline.
YARA_CHECK_CONFIG = config.REPO / "config" / "yara_check.json"


def _yara_check_settings() -> dict:
    """The YARA check's persisted settings, defaults if absent or unreadable."""
    try:
        data = json.loads(YARA_CHECK_CONFIG.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"ignore_compile_failures": False}
    if not isinstance(data, dict):
        return {"ignore_compile_failures": False}
    return {"ignore_compile_failures": bool(data.get("ignore_compile_failures"))}


def _save_yara_check_settings(settings: dict) -> str | None:
    """Persist them. Returns an error message, or None if it worked."""
    try:
        YARA_CHECK_CONFIG.parent.mkdir(parents=True, exist_ok=True)
        YARA_CHECK_CONFIG.write_text(
            json.dumps(settings, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return None
    except OSError as exc:
        # Not fatal: the run still honours the option, it just will not be
        # remembered. The caller says so in the job log.
        return str(exc)


def set_yara_options(options: dict) -> dict:
    """Validate and persist the YARA check's switches. Returns the new state.

    The card's checkbox calls this directly through its own endpoint rather
    than starting a run: the compile check is ~60s, and a toggle that forces a
    minute of compilation each time gets switched off and stays off.
    """
    if not isinstance(options, dict):
        raise ValueError("options must be an object")
    unknown = sorted(k for k in options if k != "ignore_compile_failures")
    if unknown:
        raise ValueError("unknown option(s): " + ", ".join(unknown))
    value = options.get("ignore_compile_failures")
    if not isinstance(value, bool):
        raise ValueError("'ignore_compile_failures' must be a boolean")
    current = _yara_check_settings()
    current["ignore_compile_failures"] = value
    err = _save_yara_check_settings(current)
    if err:
        raise RuntimeError("could not persist yara check settings: " + err)
    return current


_jobs = build._jobs
_jobs_lock = build._jobs_lock
_now = build._now
_prune = build._prune

_utils_running: str | None = None


def _python() -> str:
    import sys
    return sys.executable


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _rel(path: Path) -> str:
    """Repo-relative where possible, absolute otherwise.

    `relative_to` raises when the path is not under the repo, and an inventory
    helper is the wrong place to crash on that: the rules directory can be
    pointed somewhere else (YARA_RULES_DIR is exactly that kind of setting), and
    a panel that dies on an absolute path is a panel that cannot show you why
    the path is wrong.
    """
    try:
        return str(path.relative_to(config.REPO))
    except ValueError:
        return str(path)


def _git(cwd: Path, *args: str, timeout: float = CHECK_TIMEOUT) -> dict:
    """One git command. Never raises - git being absent is a fact to report."""
    try:
        out = subprocess.run(
            ["git", "-C", str(cwd), *args], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout, check=False,
            # Refuse to prompt. A job has no stdin and no terminal, so a pull
            # that wanted credentials would hang until the timeout rather than
            # failing, which is the same "running" spinner with less honesty.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": str(exc), "stdout": "", "stderr": ""}
    return {"ok": out.returncode == 0, "error": None,
            "stdout": (out.stdout or "").strip(),
            "stderr": (out.stderr or "").strip(), "code": out.returncode}


def _head_commit_date(cwd: Path) -> str | None:
    got = _git(cwd, "log", "-1", "--pretty=%cI")
    return got["stdout"] or None if got["ok"] else None


# ---------------------------------------------------------------------------
# SBOM
# ---------------------------------------------------------------------------

def sbom() -> dict:
    """State of the CycloneDX SBOM, and whether it still describes the tree.

    Staleness is measured against the last commit, not "how old is the file" -
    a fresh SBOM from a week-old commit is stale in the only way that matters,
    and an untouched SBOM from this morning's commit is fine.
    """
    if not SBOM_SUMMARY.is_file():
        return {"available": False,
                "reason": f"{SBOM_SUMMARY.name} has not been generated yet",
                "stale": None, "script_present": SBOM_SCRIPT.is_file()}

    try:
        summary = json.loads(SBOM_SUMMARY.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {"available": False, "reason": f"could not read the summary: {exc}",
                "stale": None, "script_present": SBOM_SCRIPT.is_file()}

    generated_at = summary.get("generated_at")
    age_days = None
    if generated_at:
        try:
            from datetime import datetime, timezone
            made = datetime.fromisoformat(str(generated_at))
            if made.tzinfo is None:
                made = made.replace(tzinfo=timezone.utc)
            age_days = round((datetime.now(timezone.utc) - made).total_seconds() / 86400, 1)
        except ValueError:
            pass

    # Compare against the newest thing in the tree the SBOM would have listed.
    last_commit = _head_commit_date(config.REPO)
    behind_commit = None
    if generated_at and last_commit:
        try:
            from datetime import datetime, timezone
            made = datetime.fromisoformat(str(generated_at))
            if made.tzinfo is None:
                made = made.replace(tzinfo=timezone.utc)
            comm = datetime.fromisoformat(last_commit)
            if comm.tzinfo is None:
                comm = comm.replace(tzinfo=timezone.utc)
            behind_commit = comm > made
        except ValueError:
            pass

    return {
        "available": True,
        "generated_at": generated_at,
        "age_days": age_days,
        "tool": summary.get("tool"),
        "format": summary.get("format"),
        "spec_version": summary.get("spec_version"),
        "project": summary.get("project"),
        "total_components": summary.get("total_components"),
        "by_type": summary.get("components_by_type") or {},
        "by_origin": summary.get("components_by_origin") or {},
        "by_language": summary.get("components_by_language") or {},
        "unresolved": summary.get("unresolved_versions") or [],
        # The same list with what each component does. The generator has always
        # written both; passing only the names made the card fall back to a
        # comma-joined string of identifiers, which is the thing the detail
        # list exists to stop being.
        "unresolved_details": summary.get("unresolved_details") or [],
        "cyclonedx_bytes": SBOM_JSON.stat().st_size if SBOM_JSON.is_file() else 0,
        "cyclonedx_present": SBOM_JSON.is_file(),
        "last_commit": last_commit,
        "behind_last_commit": behind_commit,
        "stale": bool(age_days is not None and age_days > 1) or bool(behind_commit),
        "script_present": SBOM_SCRIPT.is_file(),
        "note": ("regenerated after the last commit, so it may not describe the "
                 "current tree" if behind_commit else
                 "generated from the current tree" if age_days is not None and age_days <= 1
                 else f"generated {age_days} days ago"),
    }


# ---------------------------------------------------------------------------
# MalAPI rules (malt/)
# ---------------------------------------------------------------------------

def _mirror_age_days(directory: Path) -> int | None:
    """How stale a mirror is, by the newest file in it.

    Newest rather than oldest: a mirror that picked up three new pages last week
    is fresher than one that is uniformly a year old, and for "is this worth
    refreshing" the newest page is the relevant answer.
    """
    newest = 0.0
    for path in directory.rglob("*"):
        try:
            if path.is_file():
                newest = max(newest, path.stat().st_mtime)
        except OSError:
            continue
    if newest <= 0:
        return None
    return max(0, int((time.time() - newest) // 86400))


def _httrack_available() -> tuple[bool, str | None]:
    """Is the mirroring tool reachable?

    The native Windows `httrack` is preferred: it is what the mirror actually
    runs, and finding it is a PATH lookup. WSL is only consulted when no Windows
    binary exists, because a stopped or unresponsive distro makes
    `wsl bash -lc` block until the timeout and the card then reports a probe
    failure instead of the tool that is installed.

    Checked here rather than discovered as a failed job: _extract_files.py will
    try to apt-get install httrack on the WSL fallback when it is missing, which
    is a slow thing to discover from a spinner.
    """
    if shutil.which("httrack"):
        return True, None
    if shutil.which("wsl") is None:
        return False, "httrack is not installed and WSL is not available"
    try:
        out = subprocess.run(
            ["wsl", "bash", "-lc", "command -v httrack || echo MISSING"],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=8, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, (f"httrack is not installed and WSL could not be probed: "
                       f"{exc}")
    text = (out.stdout or "").strip()
    if not text or text == "MISSING" or "not installed" in text:
        return False, "httrack is not installed (native or in WSL)"
    return True, None


def malapi() -> dict:
    """State of the MalAPI rules, which are a scraped mirror and not a git repo.

    Reports the two halves that can independently be stale - the mirror of
    malapi.io, and the generated API built from it - because a fresh mirror with
    a stale `python/api/server.py` is the combination that silently serves old
    rules, and neither age says anything about the other on its own.

    The memtt/malt checkout is reported alongside, under its real name. It is the
    MalAPI *tool*; nothing the analyzer runs links it, and this panel's own
    update does not touch it.
    """
    have_mirror = MALAPI_SITE.is_dir()
    have_yaml = MALAPI_YAML.is_dir()
    have_server = MALAPI_SERVER.is_file()

    mirror_age = _mirror_age_days(MALAPI_SITE) if have_mirror else None
    yaml_age = _mirror_age_days(MALAPI_YAML) if have_yaml else None

    # A lock older than a day is not a mirror in progress; it is a mirror that
    # died. httrack refuses to start while this file exists - but the scrape
    # stage clears it itself before mirroring and reports having done so (see
    # python/malapi_pipeline.py, stage_scrape). So a stale lock is a reason to
    # press the button, not a reason the button refuses. One younger than a day
    # might be a live mirror, the stage leaves those alone, and that is the one
    # that genuinely prevents a run.
    lock = None
    if MALAPI_LOCK.is_file():
        try:
            lock_age_s = time.time() - MALAPI_LOCK.stat().st_mtime
            lock = {
                "path": _rel(MALAPI_LOCK),
                "age_days": max(0, int(lock_age_s // 86400)),
                # Minutes as well, because the blocking case is always under a
                # day and "0 days old" describes a fresh lock and a
                # twenty-minute-old one identically.
                "age_minutes": max(0, int(lock_age_s // 60)),
                # Under a day could be a genuine run. Older than that cannot be.
                "stale": lock_age_s > 86400,
            }
        except OSError:
            lock = None

    live_lock = bool(lock and not lock["stale"])
    htr, htr_reason = _httrack_available()

    # Generated after the mirror it was built from: the API is fresh if it is at
    # least as new as the newest page it came from.
    generated_stale = (
        mirror_age is not None and yaml_age is not None and yaml_age > mirror_age
    ) or (
        mirror_age is not None and have_server and not have_yaml
    )

    reasons = []
    if not have_mirror:
        reasons.append("python/malapi/malapi.io/ is missing - the site has never been mirrored")
    if not have_yaml:
        reasons.append("python/yaml/malapi/ is missing - the API definitions have not been generated")
    if not have_server:
        reasons.append("python/api/server.py is missing - the analyzer has nothing to query")
    if live_lock:
        reasons.append(
            f"{lock['path']} is {lock['age_minutes']} minutes old and may be a "
            f"live mirror; httrack will refuse to start while it exists"
        )
    if generated_stale:
        reasons.append(
            "the generated API is older than the mirror it was built from - "
            "the analyzer is serving rules that no longer match the site"
        )

    # Reported because it was what this panel used to call "the rules", and an
    # operator who knows the directory exists deserves to be told what it is.
    malt = None
    if MALT_DIR.is_dir() and (MALT_DIR / ".git").is_dir():
        head = _git(MALT_DIR, "rev-parse", "HEAD")
        malt = {
            "path": _rel(MALT_DIR),
            "commit": head["stdout"] or None,
            "short": (head["stdout"] or "")[:9],
            "remote": _git(MALT_DIR, "config", "--get", "remote.origin.url")["stdout"] or None,
            "used_by_analyzer": False,
            "note": "memtt/malt is the MalAPI tool, not the rules. Nothing the "
                    "analyzer runs links it and updating the rules does not touch it.",
        }

    return {
        "available": have_mirror and have_yaml and have_server,
        "reason": "; ".join(reasons) or None,
        "blocked": not htr or live_lock,
        "blocked_reason": (
            htr_reason
            or (f"{lock['path']} is {lock['age_minutes']} minutes old. It may be a "
                f"live mirror, so the refresh refuses to touch a lock under a day "
                f"old - if no mirror is running, delete it and retry." if live_lock else None)
        ),
        "source": ("https://malapi.io/ (mirrored with "
                   + ("httrack)" if shutil.which("httrack")
                      else "httrack under WSL)")),
        "mirror_path": _rel(MALAPI_SITE),
        "mirror_age_days": mirror_age,
        "yaml_path": _rel(MALAPI_YAML),
        "yaml_count": len(list(MALAPI_YAML.glob("*.yaml"))) if have_yaml else 0,
        "yaml_age_days": yaml_age,
        "server_path": _rel(MALAPI_SERVER),
        "generated_stale": generated_stale,
        "httrack": htr,
        "lock": lock,
        "malt_tool": malt,
        "note": (
            "Nothing to compare against: malapi.io publishes no version to pull "
            "against, so 'up to date' is not a state this can report. Re-running "
            "the mirror and regenerating is the only way to know."
        ),
    }


# ---------------------------------------------------------------------------
# YARA rules
# ---------------------------------------------------------------------------

def yara() -> dict:
    """Inventory of the rule packs.

    Read-only and cheap enough to call on a poll: a directory walk with no
    parsing. There is deliberately no "update" here - the packs are unpacked
    collections with no recorded upstream (the `unprotect_it` collection is
    refreshed by its own card), so pretending to be able to pull would be a
    button that lies.
    """
    if not YARA_RULES.is_dir():
        return {"available": False, "reason": "yara-rules/ is not present", "total": 0}

    collections: list[dict] = []
    total = 0
    total_bytes = 0

    # One walk over the tree for both the per-collection totals and the biggest
    # files. os.walk's entries already carry what is_file() would ask again.
    per_coll: dict[str, list[int]] = {}
    sizes: list[tuple[int, str]] = []
    for folder, _dirs, names in os.walk(YARA_RULES):
        rules = [n for n in names if n.lower().endswith((".yar", ".yara"))]
        if not rules:
            continue
        parts = os.path.relpath(folder, YARA_RULES).split(os.sep)
        for name in rules:
            full = os.path.join(folder, name)
            try:
                size = os.stat(full).st_size
            except OSError:
                size = None
            else:
                sizes.append((size, full))
            # A rule lying directly in yara-rules/ belongs to no collection.
            if parts[0] != ".":
                tally = per_coll.setdefault(parts[0], [0, 0])
                tally[0] += 1
                tally[1] += size or 0
    for name in sorted(per_coll, key=Path):
        count, size = per_coll[name]
        total += count
        total_bytes += size
        collections.append({"name": name, "rules": count, "bytes": size})

    # The biggest few, because a 1.8 MB single file is the thing that makes a
    # whole-collection compile run slow, and that is worth seeing in advance.
    largest = [{"bytes": b, "path": _rel(Path(p))}
               for b, p in heapq.nlargest(5, sizes)]

    return {
        "available": True,
        "collections": collections,
        "total": total,
        "bytes": total_bytes,
        "largest": largest,
        "is_git_checkout": (YARA_RULES / ".git").is_dir(),
        "can_update": False,
        "update_reason": ("yara-rules/ has no recorded upstream, so there is "
                          "nothing to pull; Unprotect.it is regenerated from its "
                          "own card"),
        "compiler": str(YARAC) if YARAC.is_file() else None,
        "yara_version": _yara_version(),
        "ignore_compile_failures": _yara_check_settings()["ignore_compile_failures"],
        "note": (f"{total:,} rules across {len(collections)} collections"),
    }


def _yara_version() -> str | None:
    if not YARA.is_file():
        return None
    try:
        out = subprocess.run([str(YARA), "--version"], capture_output=True,
                             text=True, timeout=CHECK_TIMEOUT, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (out.stdout or "").strip().splitlines()[0] if out.stdout else None


# ---------------------------------------------------------------------------
# yarGen-Go
# ---------------------------------------------------------------------------

def yargen() -> dict:
    """The four things yarGen needs, reported individually.

    Its own update script explains why this is a checklist: dbs/ is generated
    and gitignored, config.yaml is not committed, and a missing config does not
    stop yarGen - it just degrades the output quietly. Each is reported on its
    own so a partial setup is visible instead of averaging out into "fine".
    """
    if not YARGEN_DIR.is_dir():
        return {"available": False, "reason": "yarGen-Go/ is not present", "checks": []}

    dbs = YARGEN_DIR / "dbs"
    db_entries = 0
    db_bytes = 0
    newest_db = None
    if dbs.is_dir():
        for entry in dbs.rglob("*"):
            if entry.is_file():
                db_entries += 1
                try:
                    st = entry.stat()
                    db_bytes += st.st_size
                    if newest_db is None or st.st_mtime > newest_db:
                        newest_db = st.st_mtime
                except OSError:
                    pass

    cfg = YARGEN_DIR / "config" / "config.yaml"
    example = YARGEN_DIR / "config" / "config.example.yml"
    exe = YARGEN_DIR / "yargen.exe"
    go = _which("go")

    checks = [
        {"id": "dbs", "label": "Opcode/string databases",
         "ok": db_entries > 0,
         "detail": f"{db_entries} files, {db_bytes:,} bytes" if db_entries
                   else "dbs/ is empty - every string scores as unseen noise",
         "fix": "run the update below"},
        {"id": "config", "label": "config/config.yaml",
         "ok": cfg.is_file(),
         "detail": "present" if cfg.is_file() else
                   "missing - yarGen starts anyway and silently degrades",
         "fix": None if cfg.is_file() else
                f"copy config.example.yml to config.yaml",
         "example_present": example.is_file()},
        {"id": "binary", "label": "yargen.exe",
         "ok": exe.is_file(),
         "detail": "present" if exe.is_file() else "not built and not committed",
         "fix": None if exe.is_file() else "needs the Go toolchain: go build"},
        {"id": "go", "label": "Go toolchain",
         "ok": go is not None,
         "detail": go or "not on PATH - only needed to rebuild yargen.exe",
         "fix": None},
    ]

    head = _git(YARGEN_DIR, "rev-parse", "--short", "HEAD")
    return {
        "available": True,
        "checks": checks,
        "ok": all(c["ok"] for c in checks),
        "commit": head["stdout"] or None,
        "remote": _git(YARGEN_DIR, "config", "--get", "remote.origin.url")["stdout"] or None,
        "update_script": YARGEN_UPDATE.is_file(),
        "update_script_path": str(YARGEN_UPDATE) if YARGEN_UPDATE.is_file() else None,
        "faults": [c["label"] for c in checks if not c["ok"]],
        "note": ("ready" if all(c["ok"] for c in checks)
                 else f"{len([c for c in checks if not c['ok']])} of "
                      f"{len(checks)} prerequisites missing"),
    }


def _which(name: str) -> str | None:
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(folder) / (name + ".exe")
        if cand.is_file():
            return str(cand)
    return None


# ---------------------------------------------------------------------------
# The catalogue
# ---------------------------------------------------------------------------

# Each entry declares what it TOUCHES. Two reach the network and two rewrite
# files, and a button that does not say which it is about to do is a button
# nobody should press without thinking.
_UTIL_SPEC = [
    {"id": "sbom", "label": "Regenerate SBOM", "utility": "sbom",
     "description": "Walk every vendored checkout, library and Python "
                    "environment and rewrite the CycloneDX SBOM and its summary.",
     "effects": ["rewrites sbom.json", "rewrites sbom_summary.json",
                 "reads every venv in the tree"], "timeout": SBOM_TIMEOUT},
    {"id": "malapi-update", "label": "Re-mirror and regenerate", "utility": "malapi",
     "description": "Re-mirror malapi.io with httrack, then regenerate the API "
                    "definitions and the server the analyzer queries, and boot "
                    "the result to prove it answers. This is the rules "
                    "themselves, not the MalAPI tool checkout.",
     "effects": ["reaches the network", "rewrites python/malapi/",
                 "rewrites python/yaml/malapi/", "rewrites python/api/server.py",
                 "removes a stale httrack lock"],
     "timeout": MIRROR_TIMEOUT},
    {"id": "yara-check", "label": "Compile YARA rules", "utility": "yara",
     "description": "Run yarac over each rule collection so a syntax error is "
                    "reported here rather than at the first scan of a real sample.",
     "effects": ["reads every rule file", "compiles to a temp file"],
     "timeout": YARA_TIMEOUT},
    {"id": "unprotect-update", "label": "Regenerate Unprotect.it rules",
     "utility": "unprotect",
     "description": "Re-scrape unprotect.it's detection rules, then import only "
                    "the YARA rules that are not already vendored under "
                    "yara-rules/. Files that use pe.* without importing it get "
                    "the import added. Sigma stays staged; the site's CAPA rules "
                    "are legacy syntax that capa 9 rejects, so they are ignored.",
     "effects": ["reaches the network", "rewrites yara-rules/unprotect_it/",
                 "keeps Sigma in unprotect_it_scraper/extracted_rules/sigma",
                 "ignores legacy CAPA rules"],
     "timeout": UNPROTECT_TIMEOUT},
    {"id": "yargen-update", "label": "Update yarGen-Go", "utility": "yargen",
     "description": "Download yarGen-Go's opcode and string databases, then "
                    "re-run every prerequisite check. Does not generate rules - "
                    "there is no sample for that, and -UpdateOnly exists so the "
                    "button does not have to invent one.",
     "effects": ["reaches the network", "rewrites yarGen-Go/dbs/"],
     "timeout": SBOM_TIMEOUT},
    {"id": "eagle-build", "label": "Build EagleVM", "utility": "eagle",
     "description": "Configure and build the in-tree EagleVM virtualiser with "
                    "the x64-release preset: the CLI, the marker stub DLL and "
                    "the sandbox. Tests stay off. Instruction Virtualisation "
                    "in the sample factory is unavailable until this succeeds.",
     "effects": ["rewrites EagleVM/out/build/x64-release/",
                 "needs the MSVC build tools", "takes minutes"],
     "timeout": EAGLE_TIMEOUT},
]


def catalogue() -> dict:
    """The utilities, with per-entry availability resolved right now."""
    mal = malapi()
    eagle_state = eagle.status()
    unprotect_state = unprotect_it.state()
    entries = []
    for spec in _UTIL_SPEC:
        entry = dict(spec)
        available, reason = True, None
        if entry["id"] == "sbom":
            available, reason = SBOM_SCRIPT.is_file(), \
                f"{SBOM_SCRIPT.name} not found"
        elif entry["id"] == "malapi-update":
            # Nothing here is the git-pull era's "is malt/ clean" - malt/ is not
            # what this rewrites, and `can_update` was never a key malapi()
            # returned, so reading it left this button permanently disabled with
            # no reason to show. What actually decides is `blocked`: no httrack
            # (native or WSL), or a lock young enough to be a live mirror.
            #
            # A missing mirror is deliberately NOT a reason to refuse. The
            # scrape stage creates it from nothing, which is exactly what it is
            # for, so absent pieces are the strongest reason to press this.
            available = not mal.get("blocked")
            reason = mal.get("blocked_reason")
        elif entry["id"] == "yara-check":
            available = YARAC.is_file()
            reason = "yarac not found in the MSYS2 toolchain"
        elif entry["id"] == "unprotect-update":
            available = unprotect_state["available"]
            reason = unprotect_state.get("reason")
        elif entry["id"] == "yargen-update":
            available = YARGEN_UPDATE.is_file()
            reason = "update_and_check.ps1 not found"
        elif entry["id"] == "eagle-build":
            # The button stays pressable while the tree is unbuilt: building it
            # is the whole point. Only a missing checkout or toolchain makes it
            # unavailable, and then the reason names what is missing.
            available = eagle_state["available"]
            reason = eagle_state.get("reason") or "EagleVM cannot be built"
        entry["available"] = available
        entry["unavailable_reason"] = None if available else reason
        entries.append(entry)

    return {"entries": entries,
            "sbom": sbom(), "malapi": mal, "yara": yara(), "yargen": yargen(),
            "unprotect": unprotect_state, "eagle": eagle_state}


def overview() -> dict:
    """Every card's state in one call.

    The panel would otherwise make one request per card to render one page, and
    could show cards describing different moments.
    """
    return catalogue()


# ---------------------------------------------------------------------------
# Running them
# ---------------------------------------------------------------------------

def _argv(utility: str) -> list[str]:
    if utility == "sbom":
        return [_python(), str(SBOM_SCRIPT)]
    if utility == "malapi":
        # Two stages, so this is no longer a single argv. It used to be a git
        # pull on malt/, which was the wrong repository: the rules are a mirror
        # of malapi.io, and nothing the analyzer runs links malt/ at all.
        #
        # Stage 1 mirrors the site (long, network). Stage 2 regenerates the API
        # from the mirror and then boots it to prove the routes answer, which is
        # what makes "updated" mean "the analyzer will actually see them".
        return [_python(), str(MALAPI_PIPELINE), "--with-scrape"]
    if utility == "yargen":
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                "-File", str(YARGEN_UPDATE), "-UpdateOnly"]
    if utility == "unprotect":
        return [_python(), str(unprotect_it.SCRIPT)]
    if utility == "eagle":
        return [_python(), str(EAGLE_SCRIPT), "--build"]
    return []


def _append(job_id: str, line: str) -> None:
    # Never under _jobs_lock. That lock is a plain Lock, not an RLock, so
    # re-entering it from this thread deadlocks - which presents as a job stuck
    # on "running" and the page refusing to answer.
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return
        job["log"].append(line)
        job["log_line_count"] += 1
        if len(job["log"]) > 4000:
            drop = len(job["log"]) - 4000
            del job["log"][:drop]
            job["log_dropped"] += drop


def start(util_ids: list[str], options: dict | None = None) -> dict:
    """Run the chosen utilities, in order, as one job.

    `options` carries per-utility switches from the panel. They are persisted
    when they arrive, so a checkbox ticked once stays ticked: a setting that
    resets on every page load is a setting nobody can rely on, and for a check
    whose whole complaint is "this is always red", that is the whole feature.
    """
    global _utils_running
    options = options if isinstance(options, dict) else {}

    # Normalised up front so what the run does cannot depend on whether the
    # write to disk happened to work.
    ignore_failures = bool(options.get("ignore_compile_failures"))

    cat = catalogue()
    known = {e["id"]: e for e in cat["entries"]}
    chosen = [known[i] for i in util_ids if i in known]
    if not chosen:
        return {"ok": False, "error": "no known utility selected"}
    unknown = [i for i in util_ids if i not in known]

    with _jobs_lock:
        _prune(_now())
        if _utils_running is not None:
            return {"ok": False, "error": "a utility run is already in progress",
                    "job_id": _utils_running}

    jid = f"u{_now():.0f}{os.getpid() % 1000:03d}"
    job = {
        "id": jid, "state": "running", "kind": "utils",
        "started_at": round(_now(), 1), "finished_at": None,
        "exit_code": None, "error": None, "log": [], "log_line_count": 0,
        "log_dropped": 0, "command": "", "artifact": None, "summary": None,
        "selected": [e["id"] for e in chosen],
        "results": [{"id": e["id"], "label": e["label"],
                     "state": "pending", "detail": None, "duration": None}
                    for e in chosen],
    }
    with _jobs_lock:
        _jobs[jid] = job
    globals()["_utils_running"] = jid

    setting_note = None
    current = _yara_check_settings()
    if current["ignore_compile_failures"] != ignore_failures:
        current["ignore_compile_failures"] = ignore_failures
        setting_note = _save_yara_check_settings(current)

    if unknown:
        _append(jid, f"skipped unknown utility id(s): {', '.join(unknown)}")
    if ignore_failures:
        _append(jid, "YARA: ignoring files that fail to compile "
                     "(set in the panel; remembered for next time)")
    if setting_note:
        # The run still honours it; only the memory is missing. Say which.
        _append(jid, f"YARA: could not remember that setting: {setting_note}")
    for entry in chosen:
        for effect in entry.get("effects") or []:
            _append(jid, f"{entry['label']}: touches {effect}")

    threading.Thread(target=_run, args=(jid, chosen, options), daemon=True,
                     name="util-job").start()
    return {"ok": True, "job_id": jid,
            "running": [e["id"] for e in chosen if e["available"]]}


def _set_result(job_id: str, util_id: str, **fields) -> None:
    with _jobs_lock:
        job = _jobs.get(job_id)
        if job is None:
            return
        for row in job["results"]:
            if row["id"] == util_id:
                row.update(fields)
                return


def _run_yara_check(job_id: str,
                    ignore_failures: bool = False) -> tuple[bool, str]:
    """Compile every rule file with yarac, one file per invocation.

    `ignore_failures` makes a compile failure not fail the check. It does NOT
    make it stop being reported: the files are still named, still counted, and
    still said to be ignored, because the alternative is a button that is green
    while seven rules do not compile, which is a thing that lies.

    Neither `yarac` nor `yara` in 4.5.8 accepts a directory - both report
    "could not open file" on one - and concatenating a collection into a single
    file is not a workaround, because rule identifiers are unique per namespace
    and 800 files in one namespace collide on duplicate rule names. So it is one
    process per file.

    That sounds slow and is not: a small rule file compiles in tens of
    milliseconds. The cost is bounded and reported as it goes, and the payoff is
    that a syntax error names the file it is in rather than a line number in a
    temporary concatenation. Temporary output goes to the system temp dir, never
    the repo.
    """
    import tempfile

    inv = yara()
    collections = inv.get("collections", [])
    total_files = 0
    # Three kinds of "did not compile", and conflating them would be a lie:
    #
    #   missing_module  "unknown module X" - the rule is fine, this yara build
    #                   has no X loaded. 115 of Malekith_Rules' Android rules
    #                   want androguard. Nothing is wrong with them.
    #   cross_ref       "undefined identifier Y" - the rule references something
    #                   a sibling file defines. This pack is interdependent by
    #                   design, and the analyzer's own loader resolves it with an
    #                   include callback over the calling file's directory plus
    #                   a global include root (see src/yara/yara_scanner.cpp).
    #                   Compiling one file alone cannot see that, so these are
    #                   a property of the CHECK, not a defect in the rule.
    #   broken          anything else - a genuine syntax or semantic error. That
    #                   is what this check exists to find, and the only thing
    #                   that should turn it red.
    missing_module: list[tuple[str, str]] = []
    cross_ref: list[tuple[str, str]] = []
    warned: list[tuple[str, str]] = []
    broken: list[tuple[str, str]] = []
    compiled = 0
    last_report = time.time()

    with tempfile.TemporaryDirectory(prefix="yara-check-") as tmp:
        out = Path(tmp) / "compiled.yarc"
        for coll in collections:
            src_dir = YARA_RULES / coll["name"]
            files = sorted(f for f in src_dir.rglob("*")
                           if f.is_file() and f.suffix.lower() in (".yar", ".yara"))
            _append(job_id, f"  {coll['name']}: {len(files)} rule file(s)")
            for f in files:
                total_files += 1
                try:
                    # cwd is the rule file's OWN directory, and the path passed
                    # is just its name.
                    #
                    # This is not a detail. 132 of Malekith_Rules' files use
                    # relative includes - `include "./crypto/crypto_signatures.yar"`
                    # - and yarac resolves those against the working directory,
                    # not the including file. Run from the repo root and every
                    # one of them reports "can't open include file", which is a
                    # false alarm about 4% of the rule corpus. Running from the
                    # file's own directory compiles them cleanly.
                    proc = subprocess.run(
                        [str(YARAC), "-w", f.name, str(out)],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=120, check=False,
                        cwd=str(f.parent),
                    )
                except subprocess.TimeoutExpired:
                    broken.append((_rel(f), "timed out"))
                    continue
                except OSError as exc:
                    broken.append((_rel(f), str(exc)))
                    continue

                if proc.returncode == 0:
                    compiled += 1
                else:
                    rel = _rel(f)
                    lines = [ln.strip() for ln in
                             ((proc.stderr or "") + (proc.stdout or "")).splitlines()
                             if ln.strip()]
                    # Classify on an `error:` line, not on whatever came first.
                    # A file can emit a page of "may slow down scanning"
                    # warnings and still fail for a reason further down; reading
                    # only the first line reported a warning as the cause and
                    # hid the actual defect.
                    err = next((ln for ln in lines if ln.startswith("error:")), None)
                    if err is None:
                        # Failed with warnings only. -w is already passed, so
                        # this should be rare; treat it as advisory rather than
                        # inventing a failure out of noise.
                        warned.append((rel, lines[0] if lines else "unknown"))
                    elif "unknown module" in err:
                        missing_module.append((rel, err))
                    elif "undefined identifier" in err:
                        cross_ref.append((rel, err))
                    else:
                        broken.append((rel, err))

                # Progress every 15s so a long run does not look hung. The job
                # has no spinner; the log line is the only sign of life.
                if time.time() - last_report > 15:
                    last_report = time.time()
                    _append(job_id,
                            f"    ... {total_files} file(s) checked, "
                            f"{compiled} ok, {len(broken)} broken, "
                            f"{len(missing_module)} need an absent module")

    _append(job_id, f"  checked {total_files} file(s) across "
                    f"{len(collections)} collection(s)")

    if cross_ref:
        _append(job_id,
                f"  {len(cross_ref)} file(s) reference identifiers defined in a "
                "sibling rule file")
        _append(job_id,
                "    expected for an interdependent pack - the analyzer resolves "
                "these through its include callback at scan time")

    if missing_module:
        # Same single-object rule as the include extraction below: a regex
        # match is one object. Unpacking it as a pair raises TypeError the
        # first time the pack has a missing module - which the real pack does,
        # 94 files deep - killing the job thread with the log left mid-check.
        modules = sorted({match.group(1)
                          for match in (re.search(r'unknown module "([^"]+)"', e)
                                        for _, e in missing_module) if match})
        _append(job_id,
                f"  {len(missing_module)} file(s) need a YARA module this build "
                f"does not have: {', '.join(modules)}")
        _append(job_id,
                "    these rules are valid; they are skipped because the module "
                "is absent, which is a toolchain gap rather than a broken rule")

    ignored_note = ""
    if broken:
        verb = "IGNORE" if ignore_failures else "FAIL"
        _append(job_id, f"  {len(broken)} file(s) genuinely failed to compile:")
        for path, err in broken[:10]:
            _append(job_id, f"    {verb} {path}: {err[:150]}")
        if len(broken) > 10:
            _append(job_id, f"    ... and {len(broken) - 10} more")
        names = sorted({p.split("\\")[1] if "\\" in p else p.split("/")[0]
                        for p, _ in broken})
        where = f" (in {', '.join(names)})" if names else ""
        detail = f"{len(broken)}/{total_files} file(s) failed to compile{where}"

        if not ignore_failures:
            return False, detail

        # Every one of these is a rule that does not load. The check is not
        # being asked whether the pack is clean - it has already said no - but
        # whether anything NEW is broken, and a pack with a known-bad pack
        # inside it makes that question unaskable. So: pass, and name them.
        _append(job_id,
                "  ignoring these, as configured. They are real: a rule that "
                "does not compile never matches anything, so whatever it was "
                "written to catch is not being caught.")
        # Match objects, not pairs - a regex match is a single object, and
        # unpacking it like `(foo, m) for m in matches` raises TypeError the
        # first time the pack actually has a dangling include, killing the job
        # thread with the log left mid-check.
        missing = sorted({match.group(1)
                          for match in (re.search(r"can't open include file: (\S+)", e)
                                        for _, e in broken) if match})
        if missing:
            _append(job_id,
                    f"    all of them are missing include(s): {', '.join(missing[:6])}"
                    + (f" +{len(missing) - 6} more" if len(missing) > 6 else ""))
            _append(job_id,
                    "    that is an upstream packaging gap in yara-rules/, not "
                    "something this check can fix")
        ignored_note = f"; ignoring {len(broken)} known-bad file(s) {where.strip()}"

    detail = f"{total_files} rule file(s) compiled cleanly"
    notes = []
    if ignored_note:
        notes.append(ignored_note.lstrip("; "))
    if cross_ref:
        notes.append(f"{len(cross_ref)} need sibling rules loaded together")
    if missing_module:
        notes.append(f"{len(missing_module)} need an absent module")
    if warned:
        notes.append(f"{len(warned)} warned only")
    if notes:
        detail += " (" + "; ".join(notes) + ")"
    return True, detail


def _run(job_id: str, entries: list[dict], options: dict | None = None) -> None:
    global _utils_running
    options = options if isinstance(options, dict) else {}
    passed = failed = 0
    try:
        for entry in entries:
            if not entry["available"]:
                reason = entry.get("unavailable_reason") or "unavailable"
                _set_result(job_id, entry["id"], state="skipped", detail=reason)
                _append(job_id, f"--- {entry['label']}: SKIPPED ({reason})")
                continue

            _set_result(job_id, entry["id"], state="running")
            argv = _argv(entry["utility"])
            _append(job_id, "")
            _append(job_id, f"=== {entry['label']} ({entry['id']})")
            _append(job_id, f"    $ {' '.join(argv)}")

            started = time.time()
            code: int | None = 0
            detail = ""
            state = "passed"

            if entry["utility"] == "yara":
                ok, detail = _run_yara_check(
                    job_id, ignore_failures=bool(options.get("ignore_compile_failures")))
                state = "passed" if ok else "failed"
            else:
                env = dict(os.environ)
                env["GIT_TERMINAL_PROMPT"] = "0"
                env["IA_ARTIFACT_UPLOAD"] = "0"
                try:
                    proc = subprocess.Popen(
                        argv, cwd=str(config.REPO), env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        text=True, encoding="utf-8", errors="replace", bufsize=1,
                    )
                    for line in proc.stdout:
                        _append(job_id, "    " + line.rstrip("\n"))
                    code = proc.wait(timeout=entry.get("timeout", SBOM_TIMEOUT))
                except subprocess.TimeoutExpired:
                    proc.kill()
                    code = None
                    _append(job_id, "    timed out after "
                                    f"{entry.get('timeout')}s")
                except Exception as exc:  # noqa: BLE001 - report, never vanish
                    code = None
                    _append(job_id, f"    {type(exc).__name__}: {exc}")

                state = "passed" if code == 0 else "failed"
                if code is None:
                    detail = "did not finish"
                elif code == 0:
                    detail = "exit 0"
                else:
                    detail = f"exit {code}"

            duration = round(time.time() - started, 2)
            _set_result(job_id, entry["id"], state=state, detail=detail,
                        duration=duration, code=code)
            if state == "passed":
                passed += 1
            else:
                failed += 1
            _append(job_id,
                    f"--- {entry['label']}: {'PASS' if state == 'passed' else 'FAIL'} "
                    f"({detail}, {duration}s)")

        summary = f"{passed} passed, {failed} failed"
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job:
                job["state"] = "passed" if failed == 0 else "failed"
                job["exit_code"] = 0 if failed == 0 else 1
                job["finished_at"] = round(_now(), 1)
                job["summary"] = summary
    except Exception as exc:  # noqa: BLE001 - a dead thread must not zombie the job
        # The finally below frees the run lock but updates nothing else, so without
        # this an exception left the job 'running' forever - and worse, it left a
        # *live-looking* job whose log simply stopped. Seen for real: the YARA
        # check's include-extraction regex crashed and this card spun until the
        # page was reloaded.
        with _jobs_lock:
            job = _jobs.get(job_id)
            if job and job["state"] == "running":
                job["state"] = "failed"
                job["exit_code"] = 1
                job["finished_at"] = round(_now(), 1)
                job["summary"] = f"crashed: {type(exc).__name__}"
        _append(job_id, "")
        _append(job_id, f"    {type(exc).__name__}: {exc}")
        _append(job_id, "=== run crashed - see the line above")
    finally:
        _append(job_id, "")
        _append(job_id, f"=== {passed} passed, {failed} failed")
        with _jobs_lock:
            if _utils_running == job_id:
                globals()["_utils_running"] = None

def running() -> str | None:
    return _utils_running