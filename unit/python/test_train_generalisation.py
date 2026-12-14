"""Tests for ml/train.py's generalisation controls.

Two things are covered, both added to fix a measured problem:

  * time_blocks() - the whole-week partition that --time-folds builds its
    expanding-window validation on. Splitting a week across a boundary would
    leak part of a validation file's week into training.
  * pick_threshold() - the operating threshold. The old rule took the point
    estimate of the validation FPR, which put a "0.5% budget" threshold at
    0.72% on test; the new rule takes the Clopper-Pearson upper bound.

`train` lives in ml/, which conftest.py does not put on sys.path (the other
tests only reach the repo root and python/), so this file adds it for the
import and then removes it again, leaving the rest of the collection's import
state exactly as it found it.

sklearn and scipy arrive with ml/requirements.txt; the threshold tests skip
when they are missing so the suite still runs on a box that only has the panel
dependencies.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "ml"))
import train  # noqa: E402
sys.path.remove(str(REPO / "ml"))

MAX_FPR = 5e-3


def _meta(sources: list[str]) -> list[dict]:
    """meta_*.jsonl rows: one unique sha256 per row, `source` = week name."""
    return [{"sha256": f"{i:064x}", "source": s}
            for i, s in enumerate(sources)]


def _weeks(sizes: list[int]) -> list[str]:
    """Week names for blocks of consecutive rows of the given sizes."""
    out: list[str] = []
    for week, n in enumerate(sizes):
        out += [f"2024-w{week:02d}"] * n
    return out


def _needs_sklearn() -> None:
    pytest.importorskip("sklearn")
    pytest.importorskip("scipy")


class TestEarlyStoppingMetric:
    def test_auc_is_the_first_metric_early_stopping_watches(self):
        # first_metric_only=True means the FIRST entry selects the trees, and
        # the reported headline is AUC / TPR at the FPR budget - not logloss.
        assert train.DEFAULT_PARAMS["metric"][0] == "auc"


class TestTimeBlocks:
    def test_partitions_keep_into_whole_weeks_oldest_first(self):
        sources = _weeks([20] * 10)              # 10 weeks x 20 rows
        keep = np.arange(len(sources))
        blocks = train.time_blocks(_meta(sources), keep, 5)

        assert blocks is not None and len(blocks) == 5
        # a complete, disjoint partition of the deduplicated rows
        assert np.array_equal(np.sort(np.concatenate(blocks)), keep)
        # row-balanced: 200 rows over 5 blocks
        assert all(len(b) == 40 for b in blocks)
        # no week is ever split across a boundary, and weeks stay in order
        names = [{sources[int(i)] for i in b} for b in blocks]
        for block, nxt in zip(names, names[1:]):
            assert block.isdisjoint(nxt)
            assert max(block) < min(nxt)

    def test_needs_at_least_as_many_weeks_as_blocks(self):
        sources = _weeks([30, 30])
        assert train.time_blocks(_meta(sources), np.arange(60), 5) is None

    def test_unusable_metadata_returns_none(self):
        rows = np.arange(40)
        assert train.time_blocks(None, rows, 2) is None            # no sidecar
        assert train.time_blocks([{"sha256": "a"}] * 40, rows, 2) is None
        assert train.time_blocks(_meta(["one-week-only"] * 40), rows, 2) is None
        assert train.time_blocks(_meta(_weeks([40])), rows, 1) is None

    def test_lumpy_weeks_still_yield_the_requested_blocks(self):
        # Sizes chosen so the row-balanced greedy cannot close three blocks
        # before the weeks run out: the even-cut fallback must still produce
        # exactly n_blocks non-empty blocks rather than giving up.
        sources = _weeks([10, 20, 30, 40])
        keep = np.arange(len(sources))
        blocks = train.time_blocks(_meta(sources), keep, 4)

        assert blocks is not None and len(blocks) == 4
        assert all(len(b) > 0 for b in blocks)
        assert np.array_equal(np.sort(np.concatenate(blocks)), keep)


class TestFprUpperBound:
    def test_zero_false_positives(self):
        pytest.importorskip("scipy")
        n, conf = 15_000, 0.95
        got = train._fpr_upper_bound(np.array([0]), n, conf)[0]
        # Beta(1, n) quantile: 1 - (1 - conf) ** (1 / n)
        assert got == pytest.approx(1 - (1 - conf) ** (1 / n))
        assert got < MAX_FPR                          # 0/15000 certifies 0.5%

    def test_monotone_in_false_positives_and_saturates(self):
        pytest.importorskip("scipy")
        n, conf = 15_000, 0.95
        b = train._fpr_upper_bound(np.array([0, 50, n]), n, conf)
        assert b[0] < b[1] < b[2]
        assert b[2] == 1.0                            # fp == n: bound is 1


class TestPickThreshold:
    @staticmethod
    def _scores(seed: int = 0):
        rng = np.random.default_rng(seed)
        y = np.r_[np.zeros(20_000, dtype=np.int8),
                  np.ones(20_000, dtype=np.int8)]
        scores = np.r_[rng.beta(2, 8, 20_000), rng.beta(8, 2, 20_000)]
        return y, scores

    def test_conf_bound_is_at_least_as_strict_as_the_point_estimate(self):
        _needs_sklearn()
        y, scores = self._scores()
        plain = train.pick_threshold(y, scores, MAX_FPR)
        bounded = train.pick_threshold(y, scores, MAX_FPR, conf=0.95)
        assert bounded >= plain

    def test_bounded_threshold_holds_budget_and_its_bound(self):
        _needs_sklearn()
        from scipy.stats import beta
        y, scores = self._scores()
        thr = train.pick_threshold(y, scores, MAX_FPR, conf=0.95)
        neg = y == 0
        fp = int(((scores >= thr) & neg).sum())
        n = int(neg.sum())
        assert fp / n <= MAX_FPR                          # observed in budget
        assert beta.ppf(0.95, fp + 1, n - fp) <= MAX_FPR   # and so is the bound

    def test_disabled_confidence_matches_the_point_estimate(self):
        _needs_sklearn()
        from sklearn.metrics import roc_curve
        y, scores = self._scores()
        fpr, _tpr, thr = roc_curve(y, scores, drop_intermediate=False)
        ok = np.where(fpr <= MAX_FPR)[0]
        assert train.pick_threshold(y, scores, MAX_FPR) == float(thr[ok[-1]])

    def test_unusable_slice_falls_back_to_the_point_estimate(self):
        _needs_sklearn()
        # 10 benign files cannot certify FPR <= 0.5% at 95% confidence - not
        # even zero false positives can - so the bound must give way to the
        # observed-rate cut rather than leave the model flagging nothing.
        y = np.r_[np.zeros(10, dtype=np.int8), np.ones(10, dtype=np.int8)]
        scores = np.r_[np.linspace(0.0, 0.4, 10), np.linspace(0.6, 1.0, 10)]
        thr = train.pick_threshold(y, scores, MAX_FPR, conf=0.95)
        assert np.isfinite(thr)
        assert thr == train.pick_threshold(y, scores, MAX_FPR)
        neg = y == 0
        assert ((scores >= thr) & neg).sum() / neg.sum() <= MAX_FPR
