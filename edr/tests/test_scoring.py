"""Tests for static API score extraction and dynamic evidence scoring."""
import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.scoring import score_dynamic_events
from edr.host.static_analyzer import analyze_sample, static_score


def main():
    static = static_score({
        "ml": {
            "malicious_probability": 0.82,
            "verdict": "malicious",
            "threshold": 0.6,
            "low_confidence": False,
        }
    })
    assert static["score"] == 82 and static["verdict"] == "malicious"
    assert static_score({"ml_skip_reason": "model disabled"})["score"] is None

    with tempfile.TemporaryDirectory() as temp:
        run_dir = Path(temp)
        events_path = run_dir / "events.jsonl"
        events = [
            {"sensor": "process", "type": "process_start", "pid": 41,
             "data": {"pid": 41, "instance_id": "41:1", "name": "powershell.exe",
                      "cmdline": "powershell.exe -enc QUJD"}},
            {"sensor": "process", "type": "process_start", "pid": 42,
             "data": {"pid": 42, "instance_id": "42:1", "name": "whoami.exe",
                      "cmdline": "whoami.exe"}},
            {"sensor": "persistence", "type": "persistence_change",
             "data": {"key": "HKCU\\Software\\Run::test", "change": "added"}},
            {"sensor": "persistence", "type": "persistence_change",
             "data": {"key": "HKCU\\Software\\Run::test", "change": "added"}},
            {"sensor": "persistence", "type": "file_dropped",
             "data": {"path": "C:\\Temp\\created.bin", "sha256": "abc"}},
        ]
        events_path.write_text(
            "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
        dynamic = score_dynamic_events(events_path)
        assert dynamic["score"] == 70, dynamic
        assert dynamic["label"] == "high"
        assert {signal["rule"] for signal in dynamic["signals"]} == {
            "powershell_encoded", "persistence_change", "file_dropped",
        }

    # What Windows and this project do in every run must not score ...
    with tempfile.TemporaryDirectory() as temp:
        run_dir = Path(temp)
        (run_dir / "artifacts").mkdir()
        cache = "C:\\Users\\u\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content\\02460F0C"
        data, program = "a" * 64, "b" * 64
        (run_dir / "artifacts" / ("a" * 12 + "_02460F0C")).write_bytes(b"cached")
        (run_dir / "artifacts" / ("b" * 12 + "_02460F0C")).write_bytes(b"MZ\x90")

        def score(*extra, finished=True, lag=0):
            events = [
                {"sensor": "process", "type": "process_start",
                 "data": {"pid": 5, "name": "cmd.exe", "cmdline": "cmd /c E:\\Samples\\s.cmd"}},
                {"sensor": "persistence", "type": "persistence_change",
                 "data": {"key": "task::EDR_SAMPLE", "change": "added"}},
                {"sensor": "persistence", "type": "file_dropped",
                 "data": {"path": cache, "change": "created", "sha256": data}},
                {"sensor": "agent", "type": "heartbeat",
                 "data": {"sensors": {"etw": {"lag_seconds": lag}}}}, *extra]
            if finished:
                events.append({"sensor": "agent", "type": "agent_stopped", "data": {}})
            (run_dir / "events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in events), encoding="utf-8")
            return score_dynamic_events(run_dir / "events.jsonl", sample_name="s.cmd")

        clean = score()
        assert (clean["score"], clean["label"], clean["warning"]) == (
            0, "no_indicators_observed", None), clean
        # ... but a program hidden in such a cache does, whether collected or not,
        for sha256 in (program, "c" * 64, None):
            assert score({"sensor": "persistence", "type": "file_dropped", "data": {
                "path": cache + "1", "change": "created", "sha256": sha256}})["score"] == 10
        # ... and so does the sample editing the launch task to survive.
        assert score({"sensor": "persistence", "type": "persistence_change", "data": {
            "key": "task::EDR_SAMPLE", "change": "modified"}})["score"] == 25
        # A run the sensors did not keep up with never looks clean.
        for late in (score(finished=False), score(lag=45)):
            assert late["label"] == "incomplete" and late["warning"], late

    with tempfile.TemporaryDirectory() as temp:
        sample = Path(temp) / "sample.exe"
        sample.write_bytes(b"MZ test")
        seen = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                seen["path"] = self.path
                seen["body"] = self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({
                    "id": "task123",
                    "state": "done",
                    "manifest": {"ml": {"malicious_probability": 0.41, "verdict": "benign"}},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = analyze_sample(sample, {
                "api_url": f"http://127.0.0.1:{server.server_port}",
                "pipeline": "default",
                "timeout_seconds": 5,
            })
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
        assert result["score"] == 41 and result["task_id"] == "task123"
        assert seen["body"] == b"MZ test" and "wait=true" in seen["path"]
    print("OK  static score extraction, API upload, and dynamic signal scoring")


if __name__ == "__main__":
    main()
