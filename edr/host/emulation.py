"""CPU emulation: follows a program's first steps without running it on a processor.

The Qiling harness (python/qiling) runs inside the analysis VM. It pretends to be
Windows, writes down every API call, and saves the program's memory, so a packed
program shows the addresses that its file hides.

It shares the PC with the sandbox, and both rarely fit in memory. The VM is
therefore started for one file and shut down again; one that was running already
is used and left alone.
"""
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from .vm_manager import free_memory_mb

log = logging.getLogger("edr.emulation")
REPO = Path(__file__).resolve().parents[2]
RESULTS = REPO / "qiling_dlls" / "results"
LEAST_MB, RESERVE_MB = 1024, 640
MEMORY_KEY = "edr/normal_memory_mb"
ENDS = (
    ("INSN_INVALID", "the emulator does not know one of the program's processor instructions"),
    ("UNMAPPED", "the program used memory that does not exist in the emulator"),
    ("timeout", "the time limit was reached"),
)
_URL = re.compile(r"^(?:https?|ftp)://[^\s\"'<>]{4,300}$", re.I)
_NAMED = re.compile(r"^(?:Global|Local)\\")


class Skipped(Exception):
    """Why there is no emulation for this file."""


def _helper():
    path = REPO / "python" / "qiling" / "_check_vm_connection.py"
    spec = importlib.util.spec_from_file_location("edr_qiling_vm", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _memory(vm, name):
    out = subprocess.run([vm.vboxmanage_path(), "showvminfo", name, "--machinereadable"],
                         capture_output=True, text=True, timeout=30, check=True).stdout
    return int(re.search(r"^memory=(\d+)", out, re.M).group(1))


def _set_memory(vm, name, megabytes):
    subprocess.run([vm.vboxmanage_path(), "modifyvm", name, f"--memory={megabytes}"],
                   capture_output=True, timeout=60, check=True)


def _normal_memory(vm, name, *value):
    """What the VM has when nobody fitted it. Kept with the VM, so that a run that
    was killed half-way is put right by the next one."""
    out = subprocess.run([vm.vboxmanage_path(), "setextradata" if value else "getextradata", name, MEMORY_KEY,
                          *value], capture_output=True, text=True, timeout=30, check=True).stdout
    found = re.search(r"Value: (\d+)", out)
    return int(found.group(1)) if found else None


def _clean(machine, name):
    """Take the sample out of the VM again."""
    subprocess.run(["ssh", "-p", str(machine.port), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                    f"{machine.user}@{machine.host}",
                    f'rm -f "$HOME/qiling_dlls/{name}.exe" "$HOME/qiling_dlls/{name}_qiling_out.zip"'],
                   stdin=subprocess.DEVNULL, capture_output=True, timeout=30, check=False)


class _Machine:
    """The analysis VM, up for the length of a ``with`` block."""

    def __init__(self, may_start):
        self.vm, self.may_start, self.started, self.normal = _helper(), may_start, False, None
        info = self.vm.load_vm_info()
        self.name, self.host, self.port = info["VM_NAME"], info["VM_IP"], int(info.get("VM_PORT") or 22)
        self.user = info.get("VM_HOST") or "qilin"

    def __enter__(self):
        vm = self.vm
        if vm.is_vm_running(self.name)[0]:
            return self
        if not self.may_start:
            raise Skipped(f"the VM {self.name} is off")
        exists, problem = vm.does_qiling_vm_exists(self.name)
        if not exists:
            raise Skipped(problem)
        left = _normal_memory(vm, self.name)
        wanted, free = left or _memory(vm, self.name), free_memory_mb()
        self.normal = left
        if free is not None and free - RESERVE_MB < wanted:
            fits = (free - RESERVE_MB) // 128 * 128
            if fits < LEAST_MB:
                raise Skipped(f"{self.name} needs {LEAST_MB + RESERVE_MB} MB of free memory, and {free} MB are free")
            _normal_memory(vm, self.name, str(wanted))
            _set_memory(vm, self.name, fits)
            self.normal = wanted
        elif left:
            _set_memory(vm, self.name, wanted)
        self.started = True
        try:
            ok, detail = vm.start_vm(self.name)
            if not ok:
                raise Skipped(detail)
            deadline = time.monotonic() + 180
            while not vm.tcp_reachable(self.host, self.port)[0]:
                if time.monotonic() > deadline:
                    raise Skipped(f"{self.name} started, but {self.host}:{self.port} does not answer")
                time.sleep(3)
            time.sleep(5)                   # sshd listens a moment before it accepts logins
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        if not self.started:
            return
        try:
            if not self.vm.shutdown_vm(self.name)[0]:
                self.vm.stop_vm(self.name)
        except Exception as exc:            # noqa: BLE001
            log.warning("could not shut down %s: %s", self.name, exc)
        if self.normal:
            for _ in range(10):             # VirtualBox keeps the settings locked for a moment
                try:
                    _set_memory(self.vm, self.name, self.normal)
                    _normal_memory(self.vm, self.name, "")
                    return
                except (OSError, subprocess.SubprocessError):
                    time.sleep(1)
            log.warning("%s keeps less memory than before; its normal value is %s MB", self.name, self.normal)


def summarise(summary, events=()) -> dict:
    """The harness' summary.json in the few facts that help a person decide."""
    end = str(summary.get("end") or "unknown")
    reason = next((text for mark, text in ENDS if mark.lower() in end.lower()), None)
    found = [str(i) for i in summary.get("iocs") or []]
    calls = summary.get("api_counts") or {}
    return {
        "status": "complete", "finished": end == "completed",
        "end": "the program ended by itself" if end == "completed" else reason or end[:200],
        "seconds": summary.get("elapsed_s"), "arch": summary.get("arch"),
        "calls": sum(v for v in calls.values() if isinstance(v, int)),
        "functions": [{"name": k, "count": v} for k, v in list(calls.items())[:30]],
        "attack": sorted(str(v) for v in (summary.get("attack_hints") or {}).values()),
        "addresses": [i for i in found if _URL.match(i)][:25],
        "mutexes": [i for i in found if _NAMED.match(i)][:15],
        "yara": [str(y)[:100] for y in summary.get("yara_hits") or []][:25],
        "memory_images": sum(1 for d in summary.get("dump_index") or [] if d.get("pe")),
        "timeline": list(events)[:200],
    }


def _read(archive_path):
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        summary = json.loads(archive.read(next(n for n in names if n.endswith("summary.json"))))
        events = []
        log_name = next((n for n in names if n.endswith("events.jsonl")), None)
        for line in archive.read(log_name).decode("utf-8", "replace").splitlines() if log_name else ():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            # A packed program asks for hundreds of functions by name; what it does with them counts.
            if "GetProcAddress(" in str(event.get("msg")):
                continue
            if event.get("kind") not in ("setup", "peb", "start", "dump", "summary", "ioc", "report", "error"):
                events.append([event.get("t"), str(event.get("kind"))[:40], str(event.get("msg"))[:200]])
    return summary, events


def run(sample_path, sha256, artifacts_dir, cfg) -> dict:
    """Emulate one program. Never raises: without an answer it says why."""
    seconds = int(cfg.get("emulation_seconds", 60))
    stage = Path(tempfile.mkdtemp(prefix="edr-emulation-"))
    # A name of its own, so two runs never share a file in the VM or on this PC.
    name = f"edr_{sha256[:16]}"
    output = RESULTS / f"{name}_qiling_out.zip"
    try:
        if not (REPO / "qiling_dlls" / "examples" / "rootfs").is_dir():
            raise Skipped("the emulator's Windows files are missing; use the Qiling page to collect them")
        shutil.copyfile(sample_path, stage / f"{name}.exe")
        with _Machine(bool(cfg.get("emulation_start_vm", True))) as machine:
            done = subprocess.run(
                [sys.executable, str(REPO / "admin-terminal" / "qiling_upload.py"), "--no-vm-start",
                 "--no-firewall", "--timeout", str(seconds), str(stage / f"{name}.exe")],
                cwd=REPO, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=seconds + 600, check=False,
                env={**os.environ, "PYTHONUTF8": "1", "NO_COLOR": "1"})
            try:
                _clean(machine, name)
            except (OSError, subprocess.SubprocessError) as exc:
                log.warning("the sample stays in %s: %s", machine.name, exc)
        if done.returncode or not output.is_file():
            lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
            why = next((line for line in reversed(lines) if "failed:" in line), lines[-1] if lines else "")
            raise Skipped("the emulator did not finish: " + re.sub(r"\x1b\[[0-9;]*m", "", why)[:200])
        found = summarise(*_read(output))
        if artifacts_dir:
            (Path(artifacts_dir) / "emulation").mkdir(exist_ok=True)
            shutil.copyfile(output, Path(artifacts_dir) / "emulation" / "qiling_report.zip")
        return found
    except Skipped as exc:
        return {"status": "skipped", "error": str(exc)}
    except Exception as exc:                # noqa: BLE001 - the rest of the analysis matters more
        log.exception("emulation failed")
        return {"status": "skipped", "error": f"{type(exc).__name__}: {exc}"[:300]}
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        output.unlink(missing_ok=True)
