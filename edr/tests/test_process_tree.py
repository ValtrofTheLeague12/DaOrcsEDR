"""Portable tests for building the process-tree evidence report."""
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.host.process_tree import write_process_tree  # noqa: E402


def main():
    with tempfile.TemporaryDirectory() as temp:
        run_dir = Path(temp)
        events = [
            {"sensor": "process", "type": "process_observed", "pid": 10, "ts_utc": "start",
             "data": {"instance_id": "10:1", "pid": 10, "ppid": 1, "parent_instance_id": None,
                      "name": "AutoHotkey.exe", "exe": "C:\\Tools\\AutoHotkey.exe",
                      "cmdline": "demo.ahk"}},
            {"sensor": "process", "type": "process_start", "pid": 20, "ts_utc": "child-start",
             "data": {"instance_id": "20:2", "pid": 20, "ppid": 10, "parent_instance_id": "10:1",
                      "name": "cmd.exe", "exe": "C:\\Windows\\cmd.exe", "cmdline": "cmd.exe /k"}},
            {"sensor": "process", "type": "process_metrics", "pid": 20, "ts_utc": "sample",
             "data": {"instance_id": "20:2", "pid": 20, "cpu_pct": 12.5, "cpu_seconds": 2.25,
                      "rss_bytes": 2048, "vms_bytes": 4096, "threads": 2, "handles": 8,
                      "read_bytes_total": 100, "write_bytes_total": 50}},
            {"sensor": "process", "type": "process_metrics", "pid": 20, "ts_utc": "sample-2",
             "data": {"instance_id": "20:2", "pid": 20, "cpu_pct": 18.0, "cpu_seconds": 3.0,
                      "rss_bytes": 4096, "vms_bytes": 8192, "threads": 3, "handles": 9,
                      "read_bytes_total": 200, "write_bytes_total": 100}},
            {"sensor": "process", "type": "process_exit", "pid": 20, "ts_utc": "exit",
             "data": {"instance_id": "20:2", "pid": 20, "reason": "not_in_snapshot"}},
        ]
        (run_dir / "events.jsonl").write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")

        result = write_process_tree(run_dir)
        report = json.loads((run_dir / result["json"]).read_text(encoding="utf-8"))
        child = next(proc for proc in report["processes"] if proc["pid"] == 20)
        assert child["parent_instance_id"] == "10:1"
        assert child["peak_cpu_pct"] == 18.0
        assert child["peak_rss_bytes"] == 4096
        assert child["ended_at"] == "exit"
        page = (run_dir / result["html"]).read_text(encoding="utf-8")
        assert "AutoHotkey.exe" in page and "cmd.exe (PID 20)" in page
        assert "18.0% peak" in page

        (run_dir / "events.jsonl").write_text(
            json.dumps({"sensor": "process", "type": "process_observed", "pid": 1,
                        "data": {"instance_id": "1:1", "name": "<script>alert(1)</script>"}}) + "\n",
            encoding="utf-8")
        write_process_tree(run_dir)
        page = (run_dir / "process_tree.html").read_text(encoding="utf-8")
        assert "&lt;script&gt;" in page and "<script>alert(1)</script>" not in page
        print("OK  process parentage, peak metrics, exit state, and HTML escaping")


if __name__ == "__main__":
    main()
