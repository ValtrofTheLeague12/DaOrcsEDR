"""Analyses every new file by itself, and decides the clear cases if allowed to.

Runs next to the Kafka receiver, in its own thread: an analysis takes from
twenty seconds to two minutes, and the receiver must keep reading meanwhile.

It never changes a decision that exists, and it leaves a file to a person when
two pieces of evidence disagree. The static model alone is never enough: it calls
some honest installers malicious. What an endpoint reports is not used either,
because Kafka does not say who sent it. The sandbox is used only if the operator
switched that on, never with internet access, and never while its VM is in use.
"""
import logging
import threading
import time

from ..config import ConfigError, get_vm_profile, load_config
from . import records, status
from .filetypes import can_run
from .runlock import RunLock
from .vm_manager import VmError, free_memory_mb, get_backend

log = logging.getLogger("edr.autopilot")
SANDBOX_CERTAIN, SANDBOX_BAD, SANDBOX_QUIET = 80, 60, 25         # the console shows the same limits as red and green


def _trusted(cfg, signature):
    """The signer, if Windows confirmed the signature and the operator trusts it."""
    signer = str(signature.get("signer") or "").strip()
    trusted = {str(name).strip().casefold()
               for name in (cfg.get("auto") or {}).get("trusted_publishers") or []}
    return signer if signer and signature.get("valid") is True and signer.casefold() in trusted else None


def decision(cfg, seen):
    """(verdict, reason) for a file nobody has decided, or None to leave it to a person.

    ``seen`` is ``status.evidence``: everything in it was measured on this PC.
    """
    auto = cfg.get("auto") or {}
    if not (cfg.get("verdicts") or {}).get("enabled"):
        return None
    intel, model, sandbox = seen["intel"], seen["model"], seen["sandbox"]
    opinion = intel.get("verdict")
    known = any(a.get("id") == "circl_hashlookup" and a.get("verdict") == "benign"
                for a in intel.get("answers") or [])
    by_intel = opinion == "malicious"
    by_behaviour = sandbox is not None and (
        sandbox >= SANDBOX_CERTAIN or (model in ("malicious", "suspicious") and sandbox >= SANDBOX_BAD))
    if by_intel or by_behaviour:
        if not auto.get("block_malicious") or known or _trusted(cfg, seen["signature"]):
            return None
        if by_intel:
            who = [a["service"] for a in intel["answers"] if a["verdict"] == "malicious"]
            family = f" ({', '.join(intel['families'])})" if intel.get("families") else ""
            return "malicious", f"Automatic: known malware{family} to {', '.join(who)}"[:300]
        also = f", and the static analysis calls it {model}" if model in ("malicious", "suspicious") else ""
        return "malicious", f"Automatic: the sandbox gave its behaviour {sandbox}/100{also}"
    if opinion in ("malicious", "suspicious") or model in ("malicious", "suspicious") \
            or (sandbox is not None and sandbox >= SANDBOX_QUIET):
        return None
    if auto.get("release_known") and known:
        return "benign", "Automatic: on the CIRCL list of known programs, and nothing speaks against it"
    # Without a model score somebody must at least answer for the file.
    vouched = model == "benign" or seen["signature"].get("valid") is True
    if auto.get("sandbox") and seen.get("sandbox_reliable") and vouched:
        return "benign", f"Automatic: nothing found in its code or in the sandbox ({sandbox}/100)"
    return None


def release_reason(cfg, static):
    """Why this file may be released without a person, or None."""
    auto = cfg.get("auto") or {}
    signer = _trusted(cfg, static.get("signature") or {})
    if not auto.get("release_trusted") or not (cfg.get("verdicts") or {}).get("enabled") or not signer:
        return None
    if static.get("status") != "complete" or static.get("verdict") == "malicious" \
            or (static.get("threat_intel") or {}).get("verdict") in ("malicious", "suspicious"):
        return None                         # the two disagree: a person decides
    return f"Automatic: signed by {signer}, a publisher you trust"


class Autopilot:
    def __init__(self, cfg, process, decide, detonate=None):
        """``process(cfg, profile, inbox, sha256)`` returns the static result;
        ``detonate`` takes the same and runs the file in the sandbox, offline;
        ``decide(cfg, inbox, sha256, verdict, reason)`` sends a verdict."""
        self._cfg, self._process, self._decide = cfg, process, decide
        self._detonate = detonate
        self._wake, self._stop = threading.Event(), threading.Event()
        self._thread = threading.Thread(target=self._run, name="edr-autopilot", daemon=True)

    def start(self):
        self._thread.start()

    def wake(self):
        self._wake.set()

    def stop(self):
        self._stop.set()
        self._wake.set()

    def _settings(self):
        # Read again each time, so a change on the Settings page works at once.
        try:
            return load_config(self._cfg["_path"]) if self._cfg.get("_path") else self._cfg
        except (ConfigError, OSError, ValueError) as exc:
            log.warning("cannot read the settings again (%s); using the old ones", exc)
            return self._cfg

    def next(self, cfg):
        """The oldest file nobody has looked at yet."""
        waiting = [r for r in status.queue(cfg["intake"]["inbox_dir"])
                   if r.get("status") == "pending" and not r.get("verdict")
                   and not r.get("last_review_run") and not r.get("auto")]
        return waiting[-1] if waiting else None

    def step(self) -> bool:
        """Analyse one file. False when there is nothing to do."""
        cfg = self._settings()
        if not (cfg.get("auto") or {}).get("static_analysis") \
                or not (cfg.get("static_analysis") or {}).get("enabled"):
            return False
        record = self.next(cfg)
        if record is None:
            return False
        inbox, sha256 = cfg["intake"]["inbox_dir"], record["sha256"]

        def note(**values):
            records.update(inbox, sha256, lambda r: r.setdefault("auto", {}).update(values))

        # Noted before the work, so a file that kills the analysis is not tried forever.
        note(state="running", at=time.time())
        log.info("Analysing %s by itself", record.get("file_name"))
        try:
            static = self._process(cfg, get_vm_profile(cfg), inbox, sha256)
            note(state="done" if static.get("status") == "complete" else "failed",
                 at=time.time(), error=static.get("error"))
        except Exception as exc:            # noqa: BLE001 - one bad file must not end the service
            log.exception("automatic analysis of %s failed", sha256)
            note(state="failed", at=time.time(), error=str(exc)[:300])
            return True
        reason = release_reason(cfg, static)
        if reason and not (records.load(status.record_path(inbox, sha256), {})).get("verdict"):
            try:
                self._decide(cfg, inbox, sha256, "benign", reason)
                log.info("Released %s: %s", record.get("file_name"), reason)
            except (ConfigError, OSError, ValueError) as exc:
                log.error("could not release %s: %s", sha256, exc)
                note(error=f"not released: {exc}"[:300])
        return True

    def sandbox_step(self) -> bool:
        """Run one undecided file in the sandbox. False when there is nothing to do, or no room."""
        cfg = self._settings()
        if self._detonate is None or not (cfg.get("auto") or {}).get("sandbox"):
            return False
        inbox = cfg["intake"]["inbox_dir"]
        waiting = [r for r in status.queue(inbox) if not r.get("verdict") and r.get("status") == "pending"
                   and r.get("last_review_run") and not r.get("auto_sandbox")
                   and can_run(status.sample_path(inbox, r["sha256"]), r.get("file_name"))]
        if not waiting:
            return False
        profile = get_vm_profile(cfg)
        free, needed = free_memory_mb(), int(profile.get("min_memory_mb", 2048)) \
            + int(profile.get("host_reserve_mb", 768))
        try:
            if (free is not None and free < needed) or RunLock(cfg["run"]["evidence_dir"]).held_by_someone() \
                    or get_backend(profile).is_running():
                return False                # the PC or its user needs it; try again later
        except (VmError, OSError) as exc:
            log.warning("the sandbox is not available: %s", exc)
            return False
        sha256 = waiting[-1]["sha256"]
        # Noted first: a file that breaks the sandbox is not tried forever.
        records.update(inbox, sha256, lambda r: r.update(auto_sandbox=time.time()))
        log.info("Running %s in the sandbox, without internet", waiting[-1].get("file_name"))
        try:
            self._detonate(cfg, profile, inbox, sha256)
        except Exception:                   # noqa: BLE001
            log.exception("the sandbox run of %s failed", sha256)
        return True

    def decide_waiting(self) -> int:
        """Decide every waiting file whose evidence is clear. Also sees new sandbox runs."""
        cfg = self._settings()
        auto = cfg.get("auto") or {}
        if not any(auto.get(key) for key in ("block_malicious", "release_known", "sandbox")):
            return 0
        inbox, count = cfg["intake"]["inbox_dir"], 0
        waiting = [r for r in status.queue(inbox) if not r.get("verdict")]
        runs = status.runs(cfg["run"]["evidence_dir"]) if waiting else []
        for record in waiting:
            sha256 = record["sha256"]
            found = decision(cfg, status.evidence(runs, sha256))
            # Read again: the operator may have decided a moment ago.
            if not found or records.load(status.record_path(inbox, sha256), {}).get("verdict"):
                continue
            try:
                self._decide(cfg, inbox, sha256, *found)
            except (ConfigError, OSError, ValueError) as exc:
                log.error("could not send the decision about %s: %s", record.get("file_name"), exc)
                break                       # Kafka is away; the next round tries again
            log.info("%s is %s. %s", record.get("file_name"), *found)
            count += 1
        return count

    def _run(self):
        self._recover()
        while not self._stop.is_set():
            try:
                worked = self.step()
                self.decide_waiting()
                if not worked and self.sandbox_step():
                    worked = True
                    self.decide_waiting()
            except Exception:               # noqa: BLE001
                log.exception("automatic analysis stopped unexpectedly; trying again")
                worked = False
            if not worked:
                self._wake.wait(30)
                self._wake.clear()

    def _recover(self):
        """A file that was being analysed when the receiver was closed gets one more try."""
        inbox = self._cfg["intake"]["inbox_dir"]
        for record in status.queue(inbox):
            auto = record.get("auto") or {}
            if auto.get("state") != "running":
                continue

            def change(r, again=not record.get("auto_retried")):
                if again:
                    r.pop("auto", None)
                    r["auto_retried"] = True
                else:
                    r["auto"] = {"state": "failed", "error": "the receiver was closed twice "
                                 "during this analysis", "at": time.time()}
            records.update(inbox, record["sha256"], change)
