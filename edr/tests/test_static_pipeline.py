"""Tests for the EDR's static-analysis port: CLI mode and the API fallback.

    python edr/tests/test_static_pipeline.py

CLI mode spawns static_analyzer.exe directly; API mode POSTs to the REST
service. Both must return the same shape off the same static_score(), so the
orchestrator can switch between them with one config key.
"""
import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from edr.host.static_analyzer import (
    DEFAULT_CLI_PIPELINE,
    REPO_ROOT,
    StaticAnalysisError,
    _find_executable,
    _pipeline_spec,
    analyze,
    analyze_sample_cli,
    static_score,
)

SAMPLES = REPO_ROOT / "samples"


def test_pipeline_spec():
    assert _pipeline_spec({}) == DEFAULT_CLI_PIPELINE
    assert _pipeline_spec({"pipeline": "quick"}) == "quick"
    # a path wins over a bare name, and is passed through as-is
    yaml = REPO_ROOT / "pipelines" / "edr_static.yaml"
    assert _pipeline_spec({"pipeline_file": str(yaml)}) == str(yaml)
    assert _pipeline_spec({"pipeline": str(yaml)}) == str(yaml)
    # a pipeline_file that is not a file is a configuration error, not a
    # silent fall-through to the default
    try:
        _pipeline_spec({"pipeline_file": "quick"})
    except StaticAnalysisError:
        pass
    else:
        raise AssertionError("pipeline_file rejected a non-path")
    try:
        _pipeline_spec({"pipeline_file": str(REPO_ROOT / "nope.yaml")})
    except StaticAnalysisError:
        pass
    else:
        raise AssertionError("pipeline_file accepted a missing file")
    print("OK  pipeline spec resolution (bare name, path, defaults, errors)")


def test_executable_lookup():
    exe = _find_executable({})
    assert exe.is_file(), exe
    # an explicit executable that does not exist must fail loudly
    try:
        _find_executable({"executable": str(REPO_ROOT / "nope.exe")})
    except StaticAnalysisError:
        pass
    else:
        raise AssertionError("missing executable was accepted")
    print(f"OK  executable lookup -> {exe}")


def test_static_score_is_mode_agnostic():
    """The manifest shape the CLI reads must score exactly like the API's."""
    probability = 0.704453
    manifest = {
        "ml": {
            "malicious_probability": probability,
            "verdict": "inconclusive",
            "threshold": 0.8751,
            "low_confidence": False,
            "feature_source": "thrember",
        },
        "ml_skip_reason": "",
    }
    got = static_score(manifest)
    assert got["score"] == round(probability * 100), got
    assert got["probability"] == probability
    assert got["verdict"] == "inconclusive"

    # a skipped model scores None but still explains itself
    skipped = static_score({"ml_skip_reason": "scoring service not available"})
    assert skipped["score"] is None
    assert "scoring service" in skipped["reason"]

    # A program the model was not trained on: no number at all, with the reason.
    unknown = static_score({"ml": {"malicious_probability": 0.9985, "verdict": "not_applicable",
                                   "threshold": 0.9034}})
    assert unknown["score"] is None and unknown["verdict"] == "not_applicable", unknown
    assert "64-bit" in unknown["reason"], unknown
    print("OK  static_score on API-shaped and CLI-shaped manifests")


def test_cli_run():
    """End to end: spawn the analyzer, harvest artifacts, leave no debris."""
    exe = _find_executable({})
    sample = SAMPLES / "a.exe"
    if not sample.is_file():
        sample = next(SAMPLES.glob("*.exe"), None)
    if sample is None:
        print("SKIP cli run: no sample available")
        return

    exports = REPO_ROOT / "exports"
    before = {p.name for p in exports.glob("*_analysis")} if exports.is_dir() else set()

    result = analyze(sample, {"mode": "cli", "pipeline": DEFAULT_CLI_PIPELINE,
                              "timeout_seconds": 900})
    try:
        assert result["status"] == "complete", result.get("error")
        assert result["mode"] == "cli"
        assert isinstance(result["score"], int) and 0 <= result["score"] <= 100, result
        # the same keys the API path returns, so build_scores() cannot tell
        # them apart
        for key in ("status", "score", "probability", "verdict", "manifest"):
            assert key in result, key

        staging = Path(result["artifacts_dir"])
        assert staging.is_dir(), staging
        files = sorted(p.relative_to(staging) for p in staging.rglob("*") if p.is_file())
        assert any(p.name == "run_summary.json" for p in files), files
        # sections live in the extraction artifact, which is why the pipeline
        # must include the extraction phase
        assert any(p.name.endswith("_extraction.json") for p in files), files
        extraction = json.loads(
            next(staging.rglob("*_extraction.json")).read_text(encoding="utf-8"))
        assert "sections" in extraction, sorted(extraction)
        assert extraction["sections"]["count"] >= 1, extraction["sections"]

        # the unique stem is what keeps two runs of the same file apart
        assert result["manifest"]["stem"].startswith(
            result["manifest"]["stem"][:8]), result["manifest"]["stem"]
        assert len(result["manifest"]["stem"].split("_")[0]) == 8

        # no uid-prefixed export directory may survive the run
        after = {p.name for p in exports.glob("*_analysis")} if exports.is_dir() else set()
        leaked = {n for n in after - before if n[:8].isalnum() and n[8:9] == "_"}
        assert not leaked, f"leaked export dirs: {leaked}"
    finally:
        shutil.rmtree(result.get("artifacts_dir"), ignore_errors=True)
    print(f"OK  cli run on {sample.name}: score {result['score']}/100, "
          f"{len(files)} artifacts, no export debris")


def main():
    test_pipeline_spec()
    test_executable_lookup()
    test_static_score_is_mode_agnostic()
    test_cli_run()
    print("ALL OK")


if __name__ == "__main__":
    main()
