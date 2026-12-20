"""Unit tests for Track B natural-prevalence resampling and FPR helpers (Prompt 14 P14.2)."""

from __future__ import annotations

import numpy as np

from ips.synopsis_track.natural_prevalence import _metrics_at_threshold, resample_to_prevalence


def test_resample_to_prevalence_matches_target_ratio() -> None:
    rng = np.random.default_rng(7)
    y = np.array([0] * 1000 + [1] * 1000, dtype=np.int64)
    scores = np.where(y == 1, rng.normal(0.8, 0.1, 2000), rng.normal(0.2, 0.1, 2000))
    yr, sr = resample_to_prevalence(y, scores, target_prevalence=0.10, seed=42)
    achieved = float(np.mean(yr == 1))
    assert abs(achieved - 0.10) < 0.005
    assert len(yr) == len(sr)
    # Deterministic across repeats
    yr2, sr2 = resample_to_prevalence(y, scores, target_prevalence=0.10, seed=42)
    assert np.array_equal(yr, yr2)
    assert np.array_equal(sr, sr2)


def test_resample_handles_high_prevalence_without_dropping_attacks() -> None:
    y = np.array([0] * 500 + [1] * 100, dtype=np.int64)
    scores = np.linspace(0.0, 1.0, 600)
    yr, _ = resample_to_prevalence(y, scores, target_prevalence=0.65, seed=42)
    achieved = float(np.mean(yr == 1))
    assert abs(achieved - 0.65) < 0.01
    assert int((yr == 1).sum()) == 100


def test_metrics_at_threshold_reports_auprc_and_fpr() -> None:
    y = np.array([0, 0, 0, 0, 1, 1], dtype=np.int64)
    s = np.array([0.1, 0.2, 0.6, 0.3, 0.8, 0.9], dtype=np.float64)
    m = _metrics_at_threshold(y, s, threshold=0.5)
    assert m["n_benign"] == 4
    assert m["n_attack"] == 2
    assert m["fpr"] == 0.25
    assert m["recall"] == 1.0
    assert m["auprc"] == 1.0
