"""The model's verdict: only for programs it was trained on, only above its cut.

Run with the ml environment (ml/_t/venv); skipped where its packages are missing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("lightgbm")
pytest.importorskip("thrember")
np = pytest.importorskip("numpy")

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "ml"))

import serve  # noqa: E402


def vector(machine: str | None, is_pe: bool = True):
    vec = np.zeros(serve.FEATURE_DIM, dtype=np.float32)
    offsets = {name: start for name, start, _ in serve.layout()}
    vec[offsets["general"] + 2] = float(is_pe)
    if machine:
        names = [str(m).replace("IMAGE_FILE_MACHINE_", "") for m in serve.HEADER_MACHINES]
        vec[offsets["header"] + 5] = names.index(machine)
    return vec


def test_only_64_bit_programs_are_judged():
    assert serve.scope_of(vector("AMD64"))["in_scope"] is True
    for machine in ("I386", "ARM64"):
        scope = serve.scope_of(vector(machine))
        assert scope["in_scope"] is False and scope["is_pe"] is True
    assert "32-bit" in serve.scope_of(vector("I386"))["note"]
    assert serve.scope_of(vector(None, is_pe=False))["in_scope"] is False


def test_malicious_starts_at_the_validated_cut():
    assert serve.band_of(0.89, 0.9034) == "inconclusive"
    assert serve.band_of(0.9034, 0.9034) == "malicious"
    assert serve.band_of(0.29, 0.9034) == "benign"
    # Lowering the cut does not turn a weak score into "malicious".
    assert serve.band_of(0.6, 0.5) == "inconclusive"


def test_the_cut_comes_with_the_model(tmp_path):
    model = tmp_path / "model.txt"
    assert serve.operating_threshold(model) == serve.FALLBACK_THRESHOLD
    metrics = tmp_path / "model.txt.metrics.json"
    metrics.write_text(json.dumps({"operating_threshold": 0.77}), encoding="utf-8")
    assert serve.operating_threshold(model) == 0.77
    metrics.write_text(json.dumps({"operating_threshold": 7}), encoding="utf-8")
    assert serve.operating_threshold(model) == serve.FALLBACK_THRESHOLD


def test_the_pipeline_uses_the_same_cut_as_the_model():
    line = next(text for text in (REPO / "config" / "analysis.yaml").read_text(
        encoding="utf-8").splitlines() if text.startswith("ML_THRESHOLD:"))
    configured = float(line.split(":", 1)[1].strip().strip('"'))
    assert configured == pytest.approx(serve.operating_threshold(), abs=1e-4)
