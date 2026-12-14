"""Hashes that are blocked on every PC, whether the EDR has seen the file or not.

    inbox/endpoints/blocklist.json    sha256 -> note, when, by whom, and what each PC answered

An entry is an ordinary signed "malicious" verdict. The agents keep those for
good, search the user folders for the hash, and quarantine every copy. Taking a
hash off the list sends "benign", which also brings the quarantined copies back.
"""
import re
import time
from pathlib import Path

from . import records, status, verdicts

MAX_AT_ONCE, MAX_ENTRIES = 5000, 50000
EMPTY_FILE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
_HEX = re.compile(r"\b[0-9A-Fa-f]{32,128}\b")


def entries(inbox_dir) -> dict:
    return records.load(Path(inbox_dir) / "endpoints" / "blocklist.json", {})


def parse(text):
    """({sha256: note}, [unusable lines]) from pasted text: one hash per line, then an optional note."""
    found, bad = {}, []
    for line in str(text).splitlines():
        line = line.strip().strip('"')
        if not line or line.startswith(("#", "//")):
            continue
        match = next((m for m in _HEX.finditer(line) if len(m.group()) == 64), None)
        if match is None:
            bad.append(line[:80])
            continue
        note = (line[:match.start()] + " " + line[match.end():]).strip(" \t,;|*\"'")
        found.setdefault(match.group().lower(), re.sub(r"\s+", " ", note)[:200])
    return found, bad


def _protected(cfg, inbox_dir, sha256, runs):
    """Why this hash must not be blocked everywhere, or None."""
    if sha256 == EMPTY_FILE:
        return "that is the hash of every empty file"
    seen = status.evidence(runs, sha256)
    if any(a.get("id") == "circl_hashlookup" and a.get("verdict") == "benign"
           for a in seen["intel"].get("answers") or []):
        return "it is on the CIRCL list of known programs"
    signer = str(seen["signature"].get("signer") or "").strip()
    trusted = {str(n).strip().casefold() for n in (cfg.get("auto") or {}).get("trusted_publishers") or []}
    if seen["signature"].get("valid") is True and signer.casefold() in trusted:
        return f"it is signed by {signer}, a publisher you trust"
    return None


def _note_in_queue(inbox_dir, sha256, sent, by):
    records.update(inbox_dir, sha256, lambda r: r.update(verdict={**sent, "by": by}))


def add(cfg, inbox_dir, wanted, by="operator"):
    """Block every hash of ``{sha256: note}``. Returns what was added and what was refused."""
    if len(wanted) > MAX_AT_ONCE:
        raise ValueError(f"at most {MAX_AT_ONCE} hashes at once")
    known = entries(inbox_dir)
    if len(known) + len(wanted) > MAX_ENTRIES:
        raise ValueError(f"the blocklist holds at most {MAX_ENTRIES} hashes")
    runs = status.runs(cfg["run"]["evidence_dir"]) if wanted else []
    fresh, refused = {}, {}
    for sha256, note in wanted.items():
        why = _protected(cfg, inbox_dir, sha256, runs)
        if why:
            refused[sha256] = why
        elif sha256 not in known:
            fresh[sha256] = note
    sent = verdicts.publish_many(cfg, [
        (sha256, "malicious", f"Blocklist: {note}" if note else "Blocklist")
        for sha256, note in fresh.items()]) if fresh else {}

    def change(current):
        for sha256, note in fresh.items():
            current[sha256] = {"note": note, "added_at": time.time(), "by": by,
                               "decided_at": sent[sha256]["decided_at"]}
        return current
    if fresh:
        records.update_shared(inbox_dir, "blocklist", {}, change)
        for sha256 in fresh:
            _note_in_queue(inbox_dir, sha256, sent[sha256], by)
    return {"added": sorted(fresh), "refused": refused,
            "already": sorted(set(wanted) & set(known))}


def remove(cfg, inbox_dir, sha256, by="operator"):
    """Allow the file again: every PC puts its quarantined copies back."""
    if sha256 not in entries(inbox_dir):
        raise ValueError("that hash is not on the blocklist")
    sent = verdicts.publish_many(cfg, [(sha256, "benign", "Taken off the blocklist")])[sha256]
    records.update_shared(inbox_dir, "blocklist", {},
                          lambda known: {k: v for k, v in known.items() if k != sha256})
    _note_in_queue(inbox_dir, sha256, sent, by)
