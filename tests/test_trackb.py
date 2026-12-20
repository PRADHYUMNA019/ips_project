"""Unit tests for Track B (ips/synopsis_track/) — Prompt 13 B2/B3."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from ips.synopsis_track.drift import evaluate_drift_stream
from ips.synopsis_track.features import (
    CIC_SAFE_FEATURES,
    CTU13_SAFE_FEATURES,
    assert_no_forbidden_columns,
    chronological_split_by_capture,
    fit_scaler_and_transform,
    select_safe_features,
)
from ips.synopsis_track.fusion import RiskFusion, select_best_fusion
from ips.synopsis_track.models import (
    AutoencoderONNXTrackB,
    HoeffdingTreeTrackB,
    IsolationForestTrackB,
    LinearSVMTrackB,
    RandomForestTrackB,
    SmallNNONNXTrackB,
)
from ips.synopsis_track.policy import ACTION_ALLOW, ACTION_BLOCK, ACTION_THROTTLE, PolicyConfig, PolicyEngine
from ips.synopsis_track.simulator import run_event_driven_simulator
from ips.synopsis_track.test_lock import load_trackb_test_split


def _make_synth_data(n: int = 240, d: int = 10, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_ben = n // 2
    X_ben = rng.normal(0.0, 0.5, size=(n_ben, d)).astype(np.float32)
    X_atk = rng.normal(2.5, 0.5, size=(n - n_ben, d)).astype(np.float32)
    X = np.vstack([X_ben, X_atk])
    y = np.concatenate([np.zeros(n_ben, dtype=np.int64), np.ones(n - n_ben, dtype=np.int64)])
    perm = rng.permutation(n)
    return X[perm], y[perm]


def test_forbidden_columns_blocked() -> None:
    assert_no_forbidden_columns(CIC_SAFE_FEATURES)
    assert_no_forbidden_columns(CTU13_SAFE_FEATURES)
    for bad in ("Src IP", "dst_ip", "Dst Port", "Sport", "Timestamp", "Flow ID", "Label", "StartTime", "SrcAddr"):
        with pytest.raises(ValueError, match="Forbidden leaky column"):
            assert_no_forbidden_columns(["Flow Duration", bad])
    df = pd.DataFrame({"Flow Duration": [1.0], "Dst Port": [80.0]})
    with pytest.raises(ValueError):
        select_safe_features(df, ["Flow Duration", "Dst Port"])


def test_chronological_split_and_train_only_scaler() -> None:
    df = pd.DataFrame(
        {
            "capture_id": ["d1"] * 10 + ["d2"] * 10,
            "ts_epoch": list(range(10)) + list(range(100, 110)),
            "f0": np.arange(20, dtype=np.float32),
        }
    )
    tr, va, te = chronological_split_by_capture(df, 0.6, 0.2)
    assert len(tr) == 12 and len(va) == 4 and len(te) == 4
    for cid in ("d1", "d2"):
        assert tr[tr["capture_id"] == cid]["ts_epoch"].max() < va[va["capture_id"] == cid]["ts_epoch"].min()
        assert va[va["capture_id"] == cid]["ts_epoch"].max() < te[te["capture_id"] == cid]["ts_epoch"].min()
    _, [Xt, Xv, Xte] = fit_scaler_and_transform(tr[["f0"]].to_numpy(), va[["f0"]].to_numpy(), te[["f0"]].to_numpy())
    assert Xt.shape == (12, 1) and Xv.shape == (4, 1) and Xte.shape == (4, 1)


def test_all_trackb_models_fit_and_separate_toy_clusters() -> None:
    X_tr, y_tr = _make_synth_data(240, 10, seed=42)
    X_va, y_va = _make_synth_data(120, 10, seed=43)
    models = [
        RandomForestTrackB(seed=42, n_estimators=20, max_depth=6),
        LinearSVMTrackB(seed=42),
        HoeffdingTreeTrackB(seed=42),
        SmallNNONNXTrackB(seed=42, epochs=10, batch_size=64),
        IsolationForestTrackB(seed=42, n_estimators=30),
        AutoencoderONNXTrackB(seed=42, epochs=10, batch_size=64),
    ]
    for m in models:
        m.fit(X_tr, y_tr, X_va, y_va)
        p = m.score_proba(X_va)
        assert p.shape == (len(X_va),)
        assert np.all(np.isfinite(p)) and float(p.min()) >= 0.0 and float(p.max()) <= 1.0
        assert float(p[y_va == 1].mean()) > float(p[y_va == 0].mean()), f"{m.name} failed separation"
        assert m.model_size_bytes > 0


def test_risk_fusion_weights_and_val_selection() -> None:
    f = RiskFusion(mode="weighted", w_sup=0.8, w_anom=0.2)
    out = f.fuse(np.array([1.0, 0.0]), np.array([0.0, 1.0]))
    # Target assertion that kills M32 (swapped fusion weights)
    assert abs(out[0] - 0.8) < 1e-6
    assert abs(out[1] - 0.2) < 1e-6

    p_sup = np.array([0.1, 0.2, 0.85, 0.9, 0.05, 0.95])
    p_anom = np.array([0.05, 0.15, 0.7, 0.8, 0.2, 0.9])
    y = np.array([0, 0, 1, 1, 0, 1])
    best, report = select_best_fusion(p_sup, p_anom, y)
    assert best.mode in {"max", "noisy_or", "weighted", "logistic"}
    assert set(report.keys()) == {"max", "noisy_or", "weighted", "logistic"}


def test_policy_engine_actions_hysteresis_token_bucket_and_log(tmp_path: Path) -> None:
    log_p = tmp_path / "decisions.jsonl"
    eng = PolicyEngine(
        cfg=PolicyConfig(
            tau_throttle=0.4, tau_block=0.75, exit_delta=0.05, min_evidence_block=1, throttle_rate_per_s=1.0, throttle_burst=1.0
        ),
        log_path=log_p,
    )
    # Benign low risk -> ALLOW (also kills M33 inverted threshold)
    assert eng.decide(0.10, "h1", 0.0, 0)["action"] == ACTION_ALLOW
    # Mid risk -> THROTTLE (first uses 1 burst token, second at same timestamp gets rate-limited)
    r1 = eng.decide(0.50, "h1", 1.0, 1)
    r2 = eng.decide(0.50, "h1", 1.0, 2)
    assert r1["action"] == ACTION_THROTTLE and r1["rate_limited_drop"] is False
    assert r2["action"] == ACTION_THROTTLE and r2["rate_limited_drop"] is True
    # Hysteresis: 0.37 >= 0.40 - 0.05 keeps THROTTLE; 0.30 exits to ALLOW
    assert eng.decide(0.37, "h1", 5.0, 3)["action"] == ACTION_THROTTLE
    assert eng.decide(0.30, "h1", 6.0, 4)["action"] == ACTION_ALLOW
    # High risk -> BLOCK; hysteresis 0.72 >= 0.75 - 0.05 holds BLOCK
    assert eng.decide(0.85, "h2", 7.0, 5)["action"] == ACTION_BLOCK
    assert eng.decide(0.72, "h2", 8.0, 6)["action"] == ACTION_BLOCK
    eng.close()
    assert len(log_p.read_text(encoding="utf-8").splitlines()) == 7


def test_drift_controlled_review_and_delay_metrics() -> None:
    rng = np.random.default_rng(7)
    win_scores: list[np.ndarray] = []
    win_labels: list[np.ndarray] = []
    win_ts: list[float] = []
    for w in range(10):
        labels = np.array([0] * 40 + [1] * 10, dtype=np.int64)
        if w < 4:
            ben = rng.normal(0.15, 0.03, 40)
            atk = rng.normal(0.85, 0.03, 10)
        else:
            # Large suspicious shift where raising tau would collapse attack recall
            ben = rng.normal(0.75, 0.04, 40)
            atk = rng.normal(0.85, 0.03, 10)
        win_scores.append(np.clip(np.concatenate([ben, atk]), 0.0, 1.0))
        win_labels.append(labels)
        win_ts.append(float(w * 60))

    for det in ("ADWIN", "PageHinkley"):
        guarded = evaluate_drift_stream(
            win_scores, win_labels, win_ts, drift_onset_window=4, base_threshold=0.45, detector_name=det, guarded=True
        )
        unguarded = evaluate_drift_stream(
            win_scores, win_labels, win_ts, drift_onset_window=4, base_threshold=0.45, detector_name=det, guarded=False
        )
        assert guarded.total_alarms >= 1
        assert guarded.held_for_review >= 1
        assert unguarded.held_for_review == 0
        assert guarded.detection_delay_windows is None or guarded.detection_delay_windows >= 0


def test_simulator_deterministic_and_test_lock_logs(tmp_path: Path) -> None:
    ts = np.arange(100, dtype=np.float64) * 0.5
    hosts = [f"h{i % 3}" for i in range(100)]
    y = np.array([0] * 70 + [1] * 30, dtype=np.int64)
    p_sup = np.where(y == 1, 0.9, 0.1)
    p_anom = np.where(y == 1, 0.85, 0.12)
    risk = 0.65 * p_sup + 0.35 * p_anom
    r1 = run_event_driven_simulator(
        ts, hosts, p_sup, p_anom, risk, y, PolicyConfig(), tmp_path / "d1.jsonl", tmp_path / "u1.jsonl", seed=42
    )
    r2 = run_event_driven_simulator(
        ts, hosts, p_sup, p_anom, risk, y, PolicyConfig(), tmp_path / "d2.jsonl", tmp_path / "u2.jsonl", seed=42
    )
    assert r1 == r2
    assert r1["precision"] == 1.0 and r1["recall"] == 1.0 and r1["fp_blocking_rate"] == 0.0

    pq = tmp_path / "dummy_test.parquet"
    log_p = tmp_path / "TEST_ACCESS.log"
    pd.DataFrame({"a": [1, 2]}).to_parquet(pq, index=False)
    loaded = load_trackb_test_split(pq, "unit_test_check", log_path=log_p)
    assert len(loaded) == 2
    entry = log_p.read_text(encoding="utf-8")
    assert "unit_test_check" in entry and "sha256=" in entry


def test_profile_model_inference_nonzero_energy_p14_3() -> None:
    from ips.synopsis_track.run_trackb import _profile_model_inference

    X_tr, y_tr = _make_synth_data(200, 10, seed=42)
    m = SmallNNONNXTrackB(seed=42, epochs=2, batch_size=64)
    m.fit(X_tr, y_tr)
    prof = _profile_model_inference(m, X_tr)
    assert prof["cpu_us_per_decision"] > 0.0
    assert prof["est_energy_uj_per_decision"] > 0.0
    assert prof["timing_reps"] >= 5

