"""Orchestrator flow against a fake VM backend + simulated agent (no hypervisor needed)."""
import json
import socket
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.config import load_config, get_vm_profile      # noqa: E402
from edr.events import EventChain                       # noqa: E402
from edr.host import orchestrator                       # noqa: E402
from edr.host.results import create_run_dir, render_report  # noqa: E402
from edr.shipper import Shipper                         # noqa: E402


class FakeVm:
    calls = []

    def __init__(self, profile, gw_cfg, agent_cfg):
        self.gw_cfg, self.agent_cfg = gw_cfg, agent_cfg

    def check(self): pass
    def reset(self): FakeVm.calls.append("reset")
    def set_internet(self, allowed): FakeVm.calls.append(f"internet:{allowed}")
    def fit_memory(self, minimum, reserve): return {"memory_mb": 2048}
    def wait_for_guest(self, t): FakeVm.calls.append("wait_for_guest")
    def screenshot(self, p): Path(p).write_bytes(b"png")
    def copy_to_guest(self, f, d, name): FakeVm.calls.append("copy:" + name); return d + "\\" + name
    def start_capture(self, d): FakeVm.calls.append("capture"); return [Path(d) / "network_nic1.pcap"]
    def prepare_video(self, path): self.calls.append("video_ready")
    def video(self, on): self.calls.append(f"video:{on}")
    def stop_capture(self): FakeVm.calls.append("capture_off")
    def launch_sample(self, p, mode, elev): FakeVm.calls.append(f"launch:{mode}")
    def dump_memory(self, p): pass
    def take_snapshot(self, n): pass

    def start(self):
        FakeVm.calls.append("start")
        def agent():
            sh = Shipper(self.gw_cfg, self.agent_cfg, "fake")
            chain = EventChain(sh.start(), sh.send_event)
            chain.emit("agent", "agent_started", {})
            while not sh.stop_requested.wait(0.3):
                chain.emit("agent", "heartbeat", {})
            chain.emit("agent", "agent_stopped", {})
            sh.close(10)
        threading.Thread(target=agent, daemon=True).start()


def failure_modes(cfg, profile, sample, tmp):
    """A run that breaks, is stopped or collides must never look like a clean result."""
    from edr.host import status
    from edr.host.runlock import RunLock
    from edr.host.vm_manager import VmError

    def detonate(**kw):
        out = orchestrator.run_detonation(cfg, profile, sample, duration=1, approved=True, **kw)
        return out, json.loads((out / "run.json").read_text())

    original = FakeVm.fit_memory
    FakeVm.fit_memory = lambda self, *_: (_ for _ in ()).throw(VmError("not enough free memory"))
    out, run = detonate()
    assert run["status"] == "failed" and run["scores"]["dynamic"]["score"] is None, run["scores"]
    assert run["scores"]["dynamic"]["label"] == "not_run"
    FakeVm.fit_memory = original

    launch = FakeVm.launch_sample
    FakeVm.launch_sample = lambda self, *_: (_ for _ in ()).throw(KeyboardInterrupt())
    resets = FakeVm.calls.count("reset")
    out, run = detonate(internet=True)
    FakeVm.launch_sample = launch
    assert run["status"] == "interrupted" and run["internet"] is True
    assert FakeVm.calls.count("reset") == resets + 2, "the VM must be cleaned after a stop"

    root = cfg["run"]["evidence_dir"]
    lock = RunLock(root)
    assert lock.acquire()
    try:
        detonate()
        raise AssertionError("two runs shared the sandbox")
    except VmError as exc:
        assert "another analysis" in str(exc)
    # A killed process leaves "running" behind; only a held lock makes that true.
    (out / "run.json").write_text(json.dumps({**run, "status": "running"}))
    state = lambda: next(r for r in status.runs(root) if r["id"] == out.name)["status"]
    assert state() == "running"
    lock.release()
    assert state() == "interrupted"


def main():
    cfg = load_config(str(Path(__file__).resolve().parents[1] / "config.yaml"))
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    cfg["gateway"].update(connect_host="127.0.0.1", listen_host="127.0.0.1", port=port)
    tmp = Path(tempfile.mkdtemp())
    cfg["run"].update(evidence_dir=str(tmp / "ev"), duration_seconds=2, agent_timeout=10)
    sample = tmp / "sample.exe"; sample.write_bytes(b"MZfake")
    profile = get_vm_profile(cfg)
    orchestrator.get_backend = lambda p: FakeVm(p, cfg["gateway"], cfg["agent"])
    declined = orchestrator.run_detonation(
        cfg, profile, sample, duration=2,
        static_result={"status": "complete", "score": 35}, approved=False)
    declined_run = json.loads((declined / "run.json").read_text())
    assert declined_run["status"] == "awaiting_approval"
    assert declined_run["scores"]["static"]["score"] == 35
    assert declined_run["scores"]["dynamic"]["label"] == "not_run"
    assert FakeVm.calls == []

    # Intake stores samples under a name the guest cannot run.
    sample = tmp / ("a" * 64 + ".bin"); sample.write_bytes(b"MZfake")
    out = orchestrator.run_detonation(cfg, profile, sample, duration=2, approved=True,
                                      intake={"file_name": "Chrome Setup (1).exe"})
    assert "copy:Chrome_Setup__1_.exe" in FakeVm.calls, FakeVm.calls
    assert FakeVm.calls.index("capture") < FakeVm.calls.index("start")
    assert "capture_off" in FakeVm.calls
    run = json.loads((out / "run.json").read_text())
    steps = [t["step"] for t in run["timeline"]]
    assert run["error"] is None, run["error"]
    assert steps[:6] == ["run_started", "reset_vm", "fit_memory", "network_capture", "start_vm",
                         "wait_guest"], steps
    assert run["status"] == "complete" and run["internet"] is False
    # Unplugged by default, and before the guest starts.
    assert FakeVm.calls.index("internet:False") < FakeVm.calls.index("start"), FakeVm.calls
    assert steps.index("wait_sensors") < steps.index("launch") and "stop_agent" in steps, steps
    assert "sensors_not_ready" not in steps and "results/network_report.html" in run["files"]
    assert run["scores"]["dynamic"]["label"] == "unknown"
    assert "events.jsonl" in run["files"] and "results/host_before.png" in run["files"]
    assert "results/process_tree.html" in run["files"] and "results/process_tree.json" in run["files"]
    assert run["process_report"]["process_count"] == 0
    assert run["alerts"] == 0, run["alerts"]
    assert declined.name == "sample_static" and out.name == "Chrome_Setup__1_dynamic", (declined, out)
    assert [p.name for p in (tmp / "ev").iterdir() if p.is_dir() and p not in (declined, out)] == []
    for folder in (declined, out):
        page = (folder / "results" / "report.html").read_text(encoding="utf-8")
        assert "Sandbox run" in page and "results/report.html" in json.loads(
            (folder / "run.json").read_text())["files"]
    again = orchestrator.run_detonation(cfg, profile, sample, duration=2, approved=False,
                                        intake={"file_name": "Chrome Setup (1).exe"})
    assert again.name == "Chrome_Setup__1_static"
    assert create_run_dir(tmp / "ev", "Chrome Setup (1).exe", True).name == "Chrome_Setup_1_dynamic"
    assert create_run_dir(tmp / "ev", "Chrome_Setup__1_.exe", True).name == "Chrome_Setup__1_dynamic_2"
    assert create_run_dir(tmp / "ev", "..\\..\\x/" + "é" * 3 + ".exe", True).name == "sample_dynamic"
    hostile = render_report(declined, {"intake": {"file_name": "<script>alert(1)</script>"}})
    assert "<script>" not in hostile
    print("OK  orchestrator flow:", " > ".join(steps))
    failure_modes(cfg, profile, sample, tmp)
    print("    evidence files:", ", ".join(run["files"]))


if __name__ == "__main__":
    main()
