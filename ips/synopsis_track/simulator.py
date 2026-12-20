"""Deterministic event-driven Track B decision-loop simulator (Prompt 13 B3, seed 42)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.metrics import balanced_accuracy_score, f1_score, precision_score, recall_score

from ips.synopsis_track.drift import evaluate_drift_stream
from ips.synopsis_track.policy import ACTION_ALLOW, ACTION_BLOCK, ACTION_THROTTLE, PolicyConfig, PolicyEngine


def run_event_driven_simulator(
    timestamps_s: np.ndarray,
    host_ids: list[str],
    p_sup: np.ndarray,
    p_anom: np.ndarray,
    fused_risk: np.ndarray,
    y_true: np.ndarray,
    policy_cfg: PolicyConfig,
    decision_log_path: Path | None = None,
    update_log_path: Path | None = None,
    drift_onset_window: int | None = None,
    window_size: int = 200,
    seed: int = 42,
) -> dict[str, Any]:
    """Replay flows in strict chronological order, apply ALLOW/THROTTLE/BLOCK, and log decisions + drift updates."""
    _ = np.random.default_rng(seed)  # deterministic execution anchor
    order = np.argsort(timestamps_s, kind="mergesort")
    ts = np.asarray(timestamps_s, dtype=np.float64)[order]
    hosts = [host_ids[i] for i in order]
    ps = np.asarray(p_sup, dtype=np.float64)[order]
    pa = np.asarray(p_anom, dtype=np.float64)[order]
    rk = np.asarray(fused_risk, dtype=np.float64)[order]
    yt = np.asarray(y_true, dtype=np.int64)[order]

    engine = PolicyEngine(cfg=policy_cfg, log_path=decision_log_path)
    actions: list[str] = []
    try:
        for idx in range(len(ts)):
            rec = engine.decide(
                risk=float(rk[idx]),
                host_id=hosts[idx],
                ts_s=float(ts[idx]),
                flow_idx=idx,
                p_sup=float(ps[idx]),
                p_anom=float(pa[idx]),
                y_true=int(yt[idx]),
            )
            actions.append(rec["action"])
    finally:
        engine.close()

    # Treated as detected (positive mitigation) if BLOCK or THROTTLE; FP-blocking rate counts BLOCK strictly!
    mitigated = np.array([1 if a in {ACTION_BLOCK, ACTION_THROTTLE} else 0 for a in actions], dtype=np.int64)
    blocked = np.array([1 if a == ACTION_BLOCK else 0 for a in actions], dtype=np.int64)
    ben_mask = yt == 0
    fp_blocking_rate = float(np.sum(blocked & ben_mask) / max(1, int(np.sum(ben_mask))))
    fp_throttle_rate = float(np.sum((mitigated & ~blocked) & ben_mask) / max(1, int(np.sum(ben_mask))))

    # Bin chronological stream into fixed-size windows for drift monitoring
    win_scores = [rk[i : i + window_size] for i in range(0, len(rk), window_size) if len(rk[i : i + window_size]) >= 10]
    win_labels = [yt[i : i + window_size] for i in range(0, len(yt), window_size) if len(yt[i : i + window_size]) >= 10]
    win_ts = [float(ts[i]) for i in range(0, len(ts), window_size) if len(ts[i : i + window_size]) >= 10]
    onset = drift_onset_window if drift_onset_window is not None else max(1, len(win_scores) // 2)

    drift_res = evaluate_drift_stream(
        win_scores,
        win_labels,
        win_ts,
        drift_onset_window=min(onset, max(0, len(win_scores) - 1)),
        base_threshold=policy_cfg.tau_block,
        detector_name="ADWIN",
        guarded=True,
    )
    if update_log_path is not None:
        update_log_path.parent.mkdir(parents=True, exist_ok=True)
        with update_log_path.open("w", encoding="utf-8", newline="\n") as f:
            for item in drift_res.review_queue_log:
                f.write(json.dumps(item) + "\n")

    return {
        "seed": seed,
        "total_flows": int(len(ts)),
        "precision": round(float(precision_score(yt, mitigated, zero_division=0)), 4),
        "recall": round(float(recall_score(yt, mitigated, zero_division=0)), 4),
        "f1": round(float(f1_score(yt, mitigated, zero_division=0)), 4),
        "balanced_accuracy": round(float(balanced_accuracy_score(yt, mitigated)) if len(np.unique(yt)) > 1 else 0.0, 4),
        "block_only_recall": round(float(recall_score(yt, blocked, zero_division=0)), 4),
        "fp_blocking_rate": round(fp_blocking_rate, 6),
        "fp_throttle_rate": round(fp_throttle_rate, 6),
        "allow_count": int(engine.counts[ACTION_ALLOW]),
        "throttle_count": int(engine.counts[ACTION_THROTTLE]),
        "block_count": int(engine.counts[ACTION_BLOCK]),
        "throttled_rate_limit_drops": int(engine.throttled_dropped),
        "drift_delay_windows": drift_res.detection_delay_windows,
        "drift_false_alarms": drift_res.false_drift_alarms,
        "drift_held_for_review": drift_res.held_for_review,
        "recovery_time_windows": drift_res.recovery_time_windows,
    }
