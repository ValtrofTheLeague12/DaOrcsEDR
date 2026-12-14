"""Detonation orchestrator (runs on the host).

    python -m edr.host.orchestrator run samples\\sample.exe --duration 120
    python -m edr.host.orchestrator --vm win10-vmware run sample.exe
    python -m edr.host.orchestrator snapshot take edr-clean      # after building the golden image
    python -m edr.host.orchestrator restore | vms
"""
import argparse
import datetime
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import time
import uuid
from pathlib import Path

from ..attribution import FileMap, ProcessMap, iter_events
from ..config import ConfigError, get_vm_profile, load_config
from ..scoring import build_scores, score_dynamic_events
from .gateway import Gateway
from .guest_prep import prepare as prepare_guest
from .network_report import write_network_report
from .process_tree import write_process_tree
from . import screens
from .results import REPORT, RESULTS, create_run_dir, write_report
from .runlock import RunLock
from .static_analyzer import StaticAnalysisError, analyze
from .vm_manager import VmError, get_backend

log = logging.getLogger("edr.orchestrator")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _identity(path: Path) -> dict:
    """The hashes other services know a file by."""
    hashes = {name: hashlib.new(name, usedforsecurity=False) for name in ("sha256", "sha1", "md5")}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            for item in hashes.values():
                item.update(chunk)
    return {name: item.hexdigest() for name, item in hashes.items()}


RUNNABLE = {".exe", ".com", ".scr", ".pif", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".hta", ".lnk", ".msi", ".dll", ".sys", ".cpl"}


def guest_file_name(sample: Path, original_name=None) -> str:
    """The name a sample gets inside the guest.

    Intake stores samples as ``<sha256>.bin`` so they cannot be started by
    accident on the host. Launching that name in the guest opened the "Open
    with" dialog instead of the sample, so every endpoint sample was scored
    without ever having run. The original name is restored here, and a PE
    without a usable extension gets ``.exe``.
    """
    name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(str(original_name or sample.name)).name)
    name = name.strip("._")[-120:] or "sample"
    if Path(name).suffix.lower() in RUNNABLE:
        return name
    with open(sample, "rb") as stream:
        head = stream.read(4096)
    if head[:2] != b"MZ":
        return name
    offset = int.from_bytes(head[0x3C:0x40], "little")
    is_dll = (head[offset:offset + 4] == b"PE\0\0"
              and int.from_bytes(head[offset + 22:offset + 24], "little") & 0x2000)
    return name + (".dll" if is_dll else ".exe")


# What a person clicks in an installer, as keyboard scan codes: Alt with the
# letter underlined on the button, and Enter for whatever is selected.
CLICKS = ("1c 9c", "38 1e 9e b8", "38 31 b1 b8", "1c 9c", "38 17 97 b8", "38 15 95 b8")
CLICK_FIRST, CLICK_EVERY = 8, 5


def _observe(vm, duration, clicks):
    """Let the program run. Returns how many keys were pressed, and why that stopped."""
    start = time.monotonic()
    until, next_click, pressed, problem = start + duration, start + CLICK_FIRST, 0, None
    while time.monotonic() < until:             # short sleeps, so a stop request gets through
        if clicks and problem is None and time.monotonic() >= next_click:
            try:
                vm.press_keys(CLICKS[pressed % len(CLICKS)])
                pressed += 1
            except Exception as e:              # watching matters more than clicking
                problem = str(e)
            next_click = time.monotonic() + CLICK_EVERY
        time.sleep(min(1.0, max(0.0, until - time.monotonic())))
    return pressed, problem


def _dropped_programs(run_dir, owner, skip):
    """Collected programs that the sample, or nobody known, left behind."""
    found = {}
    for event in iter_events(run_dir / "events.jsonl"):
        data = event["data"]
        sha256 = str(data.get("sha256"))
        if event.get("type") != "file_dropped" or sha256 in found or sha256 == skip \
                or not re.fullmatch(r"[0-9a-f]{64}", sha256) or owner(data.get("path")) == "other":
            continue
        for path in (run_dir / "artifacts").glob(sha256[:12] + "_*"):
            with path.open("rb") as stream:
                if stream.read(2) == b"MZ":
                    found[sha256] = (data.get("path"), path)
            break
    return found


def _analyse_dropped(cfg, run_dir, results, guest_name, sample_sha256):
    """Static analysis of what the sample left behind. Nothing is run."""
    static_cfg = cfg.get("static_analysis") or {}
    limit = int(static_cfg.get("dropped_files", 0))
    if not static_cfg.get("enabled") or limit < 1 or str(static_cfg.get("mode")).lower() != "cli":
        return []
    events = list(iter_events(run_dir / "events.jsonl"))
    pids, files = ProcessMap(events, guest_name).sample_pids, FileMap(events)
    programs = _dropped_programs(run_dir, lambda path: files.owner(path, pids), sample_sha256)
    reports = []
    for sha256, (guest_path, path) in list(programs.items())[:limit]:
        entry = {"path": guest_path, "sha256": sha256, "size": path.stat().st_size}
        try:
            result = analyze(path, {**static_cfg, "pipeline_file": None, "pipeline": "edr_dropped",
                                    "capa": False, "emulation": False, "timeout_seconds": 300})
            if result.get("artifacts_dir"):
                shutil.rmtree(result["artifacts_dir"], ignore_errors=True)
            entry.update({key: result.get(key) for key in
                          ("status", "score", "verdict", "reason", "signature")},
                         yara=[m["name"] for m in ((result.get("findings") or {}).get("yara")
                                                   or {}).get("matches") or []])
        except StaticAnalysisError as e:
            entry.update(status="error", score=None, reason=str(e))
        reports.append(entry)
    if programs:
        (results / "dropped_files.json").write_text(json.dumps(
            {"programs": len(programs), "analysed": reports}, indent=2), encoding="utf-8")
    return reports


def _finish(run_dir: Path, summary: dict, network=None):
    """Write the report, then run.json with the hash of every file in the run."""
    try:
        write_report(run_dir, summary, network)
    except Exception:                           # the evidence matters more than its summary
        log.exception("report generation failed")
    summary["files"] = {p.relative_to(run_dir).as_posix(): _sha256(p)
                        for p in sorted(run_dir.rglob("*")) if p.is_file()}
    (run_dir / "run.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def run_detonation(cfg, profile, sample: Path, duration=None, keep_running=False,
                   static_result=None, approved=False, intake=None, internet=None) -> Path:
    """Analyse one sample. Only one run at a time may use the sandbox."""
    if not approved:
        return _run(cfg, profile, sample, duration, keep_running, static_result, False, intake, None)
    lock = RunLock(cfg["run"]["evidence_dir"])
    if not lock.acquire():
        raise VmError("another analysis is using the sandbox; wait for it to finish")
    try:
        if internet is None:
            internet = bool(cfg["run"].get("internet", False))
        return _run(cfg, profile, sample, duration, keep_running, static_result, True, intake, internet)
    finally:
        lock.release()


def _run(cfg, profile, sample, duration, keep_running, static_result, approved, intake,
         internet) -> Path:
    rcfg, ccfg = cfg["run"], cfg["collect"]
    sample = Path(sample)
    duration = int(duration or rcfg["duration_seconds"])
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = f"{stamp}-{uuid.uuid4().hex[:6]}"
    evidence_root = Path(rcfg["evidence_dir"])
    guest_name = guest_file_name(sample, (intake or {}).get("file_name"))
    run_dir = create_run_dir(evidence_root, guest_name, approved)
    results = run_dir / RESULTS

    timeline = []
    if intake is not None:
        (run_dir / "intake.json").write_text(
            json.dumps(intake, indent=2), encoding="utf-8")

    def mark(step, **kw):
        timeline.append({"ts_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "step": step, **kw})
        log.info("[%s] %s %s", run_id, step, kw or "")

    static_result = static_result or {
        "status": "not_requested", "score": None, "reason": "static analysis was not requested",
    }
    if static_result.get("status") not in ("not_requested", "disabled"):
        # CLI mode hands over a staging directory instead of leaving artifacts
        # behind on disk. Move it into the run so the hash chain covers the
        # analyzer's own JSON, not just the summary written below.
        staged = static_result.pop("artifacts_dir", None)
        if staged:
            source = Path(staged)
            if source.is_dir():
                dest = run_dir / "static"
                if dest.exists():
                    shutil.rmtree(dest, ignore_errors=True)
                shutil.move(str(source), str(dest))
                static_result["artifacts"] = sorted(
                    str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
            else:
                static_result["artifacts_error"] = f"static artifacts missing: {staged}"
        (run_dir / "static_analysis.json").write_text(
            json.dumps(static_result, indent=2), encoding="utf-8")
        preview = run_dir / "static" / "sample_preview.png"
        if preview.is_file():
            shutil.copyfile(preview, results / preview.name)
        mark("static_analysis", status=static_result.get("status"),
             score=static_result.get("score"),
             artifacts=len(static_result.get("artifacts") or []))

    if not approved:
        mark("detonation_not_approved")
        dynamic_result = {
            "score": None,
            "label": "not_run",
            "reason": "operator approval is required before dynamic execution",
            "coverage": {},
            "signals": [],
        }
        scores = build_scores(static_result, dynamic_result)
        (results / "scores.json").write_text(json.dumps(scores, indent=2), encoding="utf-8")
        summary = {
            "run_id": run_id, "vm_profile": profile["profile_name"], "backend": profile["backend"],
            "sample": {"name": sample.name, **_identity(sample)}, "duration": duration,
            "status": "awaiting_approval", "detonation_approved": False,
            "alerts": 0, "error": None, "timeline": timeline, "scores": scores,
            "intake": intake,
        }
        _finish(run_dir, summary)
        return run_dir

    # Written first, so a run that is killed half-way is still recognisable.
    summary = {"run_id": run_id, "vm_profile": profile["profile_name"], "backend": profile["backend"],
               "sample": {"name": sample.name, "guest_name": guest_name, **_identity(sample)},
               "duration": duration, "status": "running", "pid": os.getpid(),
               "detonation_approved": True, "internet": internet, "error": None,
               "timeline": timeline, "intake": intake,
               "scores": build_scores(static_result, {
                   "score": None, "label": "not_finished", "signals": [],
                   "reason": "the sandbox run has not finished"})}
    mark("run_started", internet=internet)
    _finish(run_dir, summary)

    gw = Gateway(cfg["gateway"], evidence_root, run_id=run_id, run_dir=run_dir)
    vm = get_backend(profile)
    error, interrupted, launched = None, False, False
    try:
        gw.start()
        vm.check()
        mark("reset_vm", snapshot=profile["clean_snapshot"])
        vm.reset()
        vm.set_internet(internet)
        mark("fit_memory", **vm.fit_memory(int(profile.get("min_memory_mb", 2048)),
                                           int(profile.get("host_reserve_mb", 768))))
        if ccfg.get("network_capture"):
            try:
                mark("network_capture", files=[p.name for p in vm.start_capture(results)])
            except VmError as e:                # still worth running: ETW has the connections
                log.warning("packet capture unavailable: %s", e)
                mark("network_capture_unavailable", error=str(e))
        filming = False
        if ccfg.get("video"):
            try:
                vm.prepare_video(results / "recording.webm")
                filming = True
            except VmError as e:
                mark("video_unavailable", error=str(e)[:300])
        mark("start_vm")
        vm.start()
        mark("wait_guest")
        vm.wait_for_guest(int(profile.get("boot_timeout", 240)))
        if rcfg.get("update_guest"):
            mark("prepare_guest")
            gw.replace_agent()
            failed = False
            try:
                prepare_guest(vm, cfg, profile["guest_user"])
            except Exception as e:              # the sensors in the snapshot still work
                failed = True
                log.warning("the sandbox sensors were not updated: %s", e)
                mark("guest_not_updated", error=str(e)[:300])
            finally:
                gw.agent_replaced(failed)
        mark("wait_agent")
        if not gw.wait_for_agent(int(rcfg["agent_timeout"])):
            raise VmError("agent never connected to the gateway (service not running? firewall? wrong connect_host?)")
        # The baseline takes over a minute on a full disk. Launching before it is
        # done files the sample's own changes under "was already there".
        mark("wait_sensors")
        if not gw.wait_sensors_ready(int(rcfg.get("sensors_timeout", 300))):
            mark("sensors_not_ready", note="file and registry changes may be incomplete")
        if ccfg.get("host_screenshots"):
            vm.screenshot(results / "host_before.png")
        mark("deploy_sample", sample=sample.name, guest_name=guest_name)
        guest_path = vm.copy_to_guest(sample, rcfg["guest_sample_dir"], guest_name)
        if filming:
            try:
                vm.video(True)
            except VmError as e:
                mark("video_unavailable", error=str(e)[:300])
        mark("launch", guest_path=guest_path, mode=rcfg["launch_mode"])
        vm.launch_sample(guest_path, rcfg["launch_mode"], bool(rcfg.get("run_elevated")))
        launched = True
        mark("observe", seconds=duration)
        pressed, problem = _observe(vm, duration, bool(rcfg.get("auto_click")))
        if pressed or problem:
            mark("auto_click", pressed=pressed, **({"error": problem} if problem else {}))
        if ccfg.get("host_screenshots"):
            vm.screenshot(results / "host_after.png")
        if filming:
            try:
                vm.video(False)
            except VmError as e:
                log.warning("could not stop the video: %s", e)
        mark("stop_agent")
        gw.request_stop()
        if not gw.wait_agent_done(int(rcfg.get("agent_stop_timeout", 240))):
            mark("agent_did_not_finish_cleanly")
        if ccfg.get("vm_memory_dump"):
            mark("vm_memory_dump")
            vm.dump_memory(run_dir / "vm_memory.elf")
        if ccfg.get("post_run_snapshot"):
            mark("post_run_snapshot", name=f"post-{run_id}")
            vm.take_snapshot(f"post-{run_id}")
    except KeyboardInterrupt:
        error, interrupted = "stopped by the operator", True
        mark("interrupted")
    except Exception as e:                      # keep going: we still want to reset and write the summary
        error = str(e)
        log.exception("run failed")
        mark("error", error=error)
    finally:
        if ccfg.get("network_capture"):
            try:
                vm.stop_capture()
            except Exception as e:
                log.warning("could not stop the packet capture: %s", e)
        if not keep_running:
            try:
                mark("reset_vm_after")
                vm.reset()
            except Exception as e:
                log.error("post-run reset failed: %s", e)
        gw.stop()
        try:
            process_report = write_process_tree(run_dir, results)
        except Exception as e:
            process_report = {"error": str(e)}
            log.exception("process tree report generation failed")
        host_ip = cfg["gateway"]["connect_host"]
        network, dropped = None, []
        if launched and not interrupted:
            try:
                mark("dropped_files")
                dropped = _analyse_dropped(cfg, run_dir, results, guest_name,
                                           summary["sample"]["sha256"])
            except KeyboardInterrupt:
                mark("dropped_files_skipped")
            except Exception:
                log.exception("analysis of the dropped files failed")
        try:
            network = write_network_report(run_dir, guest_name, control=[
                (host_ip, int(cfg["gateway"]["port"]), None),            # telemetry
                (host_ip, None, int(profile.get("ssh_port", 22)))],      # guest control
                out_dir=results)
            network_report = {"json": "network_report.json", "html": "network_report.html",
                              **network["totals"], "coverage": network["coverage"]}
        except Exception as e:
            network_report = {"error": str(e)}
            log.exception("network report generation failed")
        try:
            if not launched:
                dynamic_result = {"score": None, "label": "not_run", "signals": [], "coverage": {},
                                  "reason": f"the program was never started: {error}"}
            else:
                dynamic_result = score_dynamic_events(
                    run_dir / "events.jsonl", sample_name=guest_name, network=network,
                    dropped=dropped)
        except Exception as e:
            dynamic_result = {"score": None, "label": "error", "error": str(e), "signals": []}
            log.exception("dynamic threat scoring failed")
        try:
            started = next((t["ts_utc"] for t in timeline if t["step"] == "launch"), None)
            for video in results.glob("recording-screen*.webm"):
                os.replace(video, results / "recording.webm")
            summary["screens"] = screens.collect(run_dir, results, started) if launched else []
        except Exception:
            log.exception("the screenshots could not be sorted")
        scores = build_scores(static_result, dynamic_result)
        (results / "scores.json").write_text(json.dumps(scores, indent=2), encoding="utf-8")
        summary.pop("pid")
        summary.update(status="interrupted" if interrupted else "failed" if error else "complete",
                       alerts=gw.alert_count, error=error, process_report=process_report,
                       network_report=network_report, scores=scores, dropped_files=dropped)
        _finish(run_dir, summary, network)
    return run_dir


def main():
    ap = argparse.ArgumentParser(prog="edr-orchestrator")
    ap.add_argument("--config")
    ap.add_argument("--vm", help="VM profile to use (overrides active_vm)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="detonate a sample and collect evidence")
    r.add_argument("sample")
    r.add_argument("--duration", type=int)
    r.add_argument("--keep-running", action="store_true", help="do not reset the VM afterwards")
    r.add_argument("--internet", action=argparse.BooleanOptionalAction, default=None,
                   help="let the sample reach the internet (default: run.internet)")
    r.add_argument("--skip-static", action="store_true", help="skip the static analyzer API")
    r.add_argument("--approve-dynamic", action="store_true",
                   help="explicitly approve VM execution without an interactive prompt")
    sub.add_parser("restore", help="power off and restore the clean snapshot")
    s = sub.add_parser("snapshot", help="manage snapshots of the selected VM")
    s.add_argument("action", choices=["take", "delete", "list"])
    s.add_argument("name", nargs="?")
    sub.add_parser("vms", help="list configured VM profiles")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        cfg = load_config(args.config)
        if args.cmd == "vms":
            for name, v in cfg["vms"].items():
                mark = "*" if name == cfg["active_vm"] else " "
                print(f"{mark} {name:20} {v.get('backend'):11} {v.get('name') or v.get('vmx_path')}")
            return 0
        profile = get_vm_profile(cfg, args.vm)
        vm = get_backend(profile)
        if args.cmd == "run":
            static_cfg = cfg.get("static_analysis", {})
            if args.skip_static:
                static_result = {
                    "status": "skipped", "score": None, "reason": "--skip-static was specified",
                }
            elif static_cfg.get("enabled"):
                try:
                    static_result = analyze(args.sample, static_cfg)
                except StaticAnalysisError as e:
                    log.error("static analysis failed: %s", e)
                    static_result = {
                        "status": "error", "score": None, "mode": static_cfg.get("mode", "api"),
                        "api_url": static_cfg.get("api_url"),
                        "error": str(e),
                    }
            else:
                static_result = {
                    "status": "disabled", "score": None, "reason": "static analysis is disabled",
                }

            if static_result.get("score") is not None:
                print("static score: {}/100 ({})".format(
                    static_result["score"], static_result.get("verdict") or "model probability"))
            else:
                print("static score unavailable: {}".format(
                    static_result.get("error") or static_result.get("reason")))

            approved = args.approve_dynamic
            if not approved and sys.stdin.isatty():
                approved = input("Approve dynamic detonation in the isolated VM? [y/N] ").strip().lower() in (
                    "y", "yes")
            elif not approved:
                print("detonation not approved; review static_analysis.json, then rerun with --approve-dynamic")

            out = run_detonation(
                cfg, profile, Path(args.sample), args.duration, args.keep_running,
                static_result=static_result, approved=approved, internet=args.internet)
            print(f"evidence: {out}")
            print(f"report:   {out / RESULTS / REPORT}")
        elif args.cmd == "restore":
            vm.reset()
        elif args.cmd == "snapshot":
            if args.action == "list":
                print(vm.list_snapshots())
            elif not args.name:
                ap.error("snapshot take/delete needs a name")
            elif args.action == "take":
                vm.take_snapshot(args.name)
            else:
                vm.delete_snapshot(args.name)
        return 0
    except (ConfigError, VmError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
