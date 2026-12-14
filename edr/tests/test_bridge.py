"""Tests for endpoint sample intake, integrity checks, and approval routing."""
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.host import bridge


def _publish(assembler, data, name="sample.exe"):
    sha256 = hashlib.sha256(data).hexdigest()
    cut = len(data) // 2
    chunks = [data[:cut], data[cut:]]
    assembler.handle({
        "event": "sample_start", "sha256": sha256, "file_name": name,
        "file_size": len(data), "chunk_total": len(chunks),
        "host": "endpoint-1", "username": "analyst",
    })
    for number, chunk in enumerate(chunks):
        assembler.handle({
            "event": "sample_chunk", "sha256": sha256,
            "chunk_num": number, "chunk_total": len(chunks),
            "chunk_data": chunk.hex(),
        })
    result = assembler.handle({
        "event": "sample_complete", "sha256": sha256,
        "chunk_total": len(chunks),
    })
    return sha256, result


def main():
    with tempfile.TemporaryDirectory() as temp:
        inbox = Path(temp) / "inbox"
        assembler = bridge.SampleAssembler(inbox)
        original = b"MZ" + bytes(range(256)) * 3
        sha256, sample = _publish(assembler, original, r"..\incoming\sample.exe")
        assert sample.read_bytes() == original
        record_path = inbox / (sha256 + ".json")
        record = json.loads(record_path.read_text(encoding="utf-8"))
        assert record["status"] == "pending"
        assert record["file_name"] == "sample.exe"
        assert record["sha256"] == sha256

        with patch.object(bridge, "analyze", return_value={
            "status": "complete", "score": 25, "verdict": "benign",
        }), patch.object(bridge.orchestrator, "run_detonation") as run, \
                patch.object(bridge.sys, "stdin") as stdin:
            evidence = Path(temp) / "evidence"
            stdin.isatty.return_value = False

            def no_detonation(_cfg, _profile, _sample, **kwargs):
                assert kwargs["approved"] is False
                assert kwargs["intake"]["host"] == "endpoint-1"
                evidence.mkdir()
                (evidence / "run.json").write_text(json.dumps({
                    "status": "awaiting_approval", "error": None,
                }), encoding="utf-8")
                return evidence

            run.side_effect = no_detonation
            result = bridge.process_sample(
                {"static_analysis": {"enabled": True}}, {}, inbox, sha256)
            assert result == evidence
            run.assert_called_once()
        record = json.loads(record_path.read_text(encoding="utf-8"))
        assert record["status"] == "pending"
        assert record["last_review_run"] == str(evidence)

        damaged_sha = hashlib.sha256(b"expected").hexdigest()
        assembler.handle({
            "event": "sample_start", "sha256": damaged_sha, "file_name": "bad.exe",
            "file_size": 8, "chunk_total": 1,
        })
        assembler.handle({
            "event": "sample_chunk", "sha256": damaged_sha,
            "chunk_num": 0, "chunk_total": 1, "chunk_data": b"tampered".hex(),
        })
        try:
            assembler.handle({
                "event": "sample_complete", "sha256": damaged_sha, "chunk_total": 1,
            })
        except ValueError as exc:
            assert "sha256 mismatch" in str(exc)
        else:
            raise AssertionError("corrupt sample was accepted")
    print("OK  Kafka sample assembly, integrity verification, and approval routing")


if __name__ == "__main__":
    main()
