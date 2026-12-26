#!/usr/bin/env python3
"""demo/run_real_offline_p10.py — Pre-registered REAL-data offline experiments RQ1–RQ4 (Prompt 10 §4.4–4.6).

Strictly follows the frozen pre-registration plan `docs/EXPERIMENT_PLAN.md` (v1.0):
  - Trains unsupervised anomaly detectors ONLY on `tqh_c2_d_train.parquet` (`is_attack == 0`).
  - Calibrates EVT / Split-Conformal / Mean+3sigma ONLY on `tqh_c2_d_calib.parquet` (`is_attack == 0`).
  - Uses `tqh_c2_d_val.parquet` (`is_attack == 0`) ONLY for AE validation early-stopping & diagnostics.
  - Accesses `tqh_c2_d_test.parquet` and `iot23_benign_flows.parquet` strictly ONCE via
    `ips.data.build_splits.load_test_split(...)`, logging every access in `TEST_ACCESS.log`.
  - Evaluates 5 seeds (42..46), 5 baselines, 4 ablations, progressive [4,8,16] delay savings,
    capture-level cluster bootstrap 95% CIs (B=1000), and real-feature offline drift/poisoning replay.
  - Exports seed-42 real-trained INT8 ONNX models & thresholds to `artifacts/models_v1/` for Phase 5 & 8.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

os.environ["OMP_NUM_THREADS"] = "4"
os.environ["MKL_NUM_THREADS"] = "4"

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import torch
from sklearn.ensemble import IsolationForest
from sklearn.metrics import auc, precision_recall_curve, roc_auc_score, roc_curve
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

torch.set_num_threads(4)

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)

from ips.data.build_splits import load_test_split
from ips.drift.guard import GuardConfig, PoisoningAwareDriftGuard
from ips.drift.periodicity import SlowC2Tracker
from ips.models.autoencoder import EarlyFlowAutoencoder
from ips.models.eval_offline import compute_time_to_verdict_ms, score_onnx_model
from ips.models.evt import clopper_pearson_ci, compute_split_conformal_threshold, fit_evt_threshold
from ips.models.quantize import compare_fp32_int8, export_to_onnx, quantize_to_int8
from ips.models.train import extract_matrix_from_df, train_autoencoder

SEEDS = (42, 43, 44, 45, 46)
CHECKPOINTS = (4, 8, 16)
PALETTE = {
    "blue": "#0072B2",
    "vermillion": "#D55E00",
    "green": "#009E73",
    "purple": "#CC79A7",
    "orange": "#E69F00",
    "sky": "#56B4E9",
    "black": "#000000",
}


def get_data_root() -> str:
    return os.environ.get("IPS_DATA_ROOT", r"D:\ips_data")


def cluster_bootstrap_fpr_ci(
    captures: np.ndarray,
    fp_flags: np.ndarray,
    n_boot: int = 1000,
    seed: int = 42,
) -> Tuple[float, float]:
    """Bootstrap 95% CI by resampling whole captures with replacement (Prompt 10 §4.1)."""
    if len(fp_flags) == 0:
        return (0.0, 0.0)
    uniq_caps = np.unique(captures)
    if len(uniq_caps) <= 1:
        m = float(np.mean(fp_flags))
        return (round(m, 5), round(m, 5))
    # a resample's mean is (sum of picked captures' positives) / (their flow count); no need to rebuild arrays
    positives = np.array([fp_flags[captures == c].sum() for c in uniq_caps], dtype=np.float64)
    counts = np.array([np.count_nonzero(captures == c) for c in uniq_caps], dtype=np.int64)
    rng = np.random.default_rng(seed)
    boot_means = np.empty(n_boot, dtype=np.float64)
    for b in range(n_boot):
        picked = rng.choice(uniq_caps, size=len(uniq_caps), replace=True)
        idx = np.searchsorted(uniq_caps, picked)
        boot_means[b] = positives[idx].sum() / counts[idx].sum()
    lo, hi = np.percentile(boot_means, [2.5, 97.5])
    return (round(float(lo), 5), round(float(hi), 5))


def oracle_tpr_at_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float = 0.01) -> float:
    if len(np.unique(y_true)) < 2:
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, scores)
    valid = np.where(fpr <= target_fpr)[0]
    return float(tpr[valid[-1]]) if len(valid) > 0 else 0.0


def build_unnormalized_iat_matrix(df: pd.DataFrame, early_n: int) -> np.ndarray:
    """Ablation 2 (`no_log_iat_norm`): undo `/ 7.0` and `[0, 1.5]` cap on `log_iat_*` columns."""
    X, _, feat_cols = extract_matrix_from_df(df, early_n=early_n)
    X_raw = X.copy()
    for idx, col in enumerate(feat_cols):
        if col.startswith("log_iat_") or col == "mean_log_iat":
            X_raw[:, idx] = X_raw[:, idx] * 7.0
        elif col == "std_log_iat":
            X_raw[:, idx] = X_raw[:, idx] * 3.0
    return X_raw


def score_ae_unmasked_onnx(onnx_path: str, X: np.ndarray) -> np.ndarray:
    """Ablation 1 (`no_mask`): compute unmasked MSE over all 3k+8 dimensions including zero-padding."""
    import onnxruntime as ort

    sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
    inp_name = sess.get_inputs()[0].name
    out = sess.run(None, {inp_name: X.astype(np.float32)})[0]
    return np.mean((X.astype(np.float32) - out) ** 2, axis=1).astype(np.float32)


def score_slow_c2_tracker_on_df(
    df: pd.DataFrame,
    min_connections: int = 8,
    cv_threshold: float = 0.35,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Chronological SlowC2Tracker baseline per capture: returns (score, binary_flag, delay_s)."""
    scores = np.zeros(len(df), dtype=np.float64)
    flags = np.zeros(len(df), dtype=int)
    delays_s = np.zeros(len(df), dtype=np.float64)

    for _cap, grp in df.groupby("session_id", sort=False):
        ordered = grp.sort_values("start_ts")
        tracker = SlowC2Tracker(min_connections=min_connections, cv_threshold=cv_threshold)
        first_seen: Dict[Tuple[str, str, int], float] = {}
        for idx, row in ordered.iterrows():
            key = (str(row["src_ip"]), str(row["dst_ip"]), int(row["dport"]))
            ts = float(row["start_ts"])
            if key not in first_seen:
                first_seen[key] = ts
            res = tracker.record_connection(key[0], key[1], key[2], ts)
            if res["connections_observed"] >= min_connections:
                scores[idx] = max(0.0, 1.0 - float(res["cv"]))
                if res["is_c2_beacon"]:
                    flags[idx] = 1
                    delays_s[idx] = max(0.0, ts - first_seen[key])
    return scores, flags, delays_s


def evaluate_detector_metrics(
    y_test: np.ndarray,
    caps_test: np.ndarray,
    scores_cal: np.ndarray,
    scores_test: np.ndarray,
    scores_iot23: np.ndarray,
    caps_iot23: np.ndarray,
) -> Dict[str, Any]:
    auroc = float(roc_auc_score(y_test, scores_test)) if len(np.unique(y_test)) > 1 else 0.5
    prec, rec, _ = precision_recall_curve(y_test, scores_test)
    auprc = float(auc(rec, prec)) if len(np.unique(y_test)) > 1 else 0.0

    evt_1e3 = fit_evt_threshold(scores_cal, target_fpr=0.001)
    evt_1e2 = fit_evt_threshold(scores_cal, target_fpr=0.01)
    tau_1e3 = float(evt_1e3["threshold"])
    tau_1e2 = float(evt_1e2["threshold"])

    ben = y_test == 0
    atk = y_test == 1
    pred_1e3 = (scores_test >= tau_1e3).astype(int)
    pred_1e2 = (scores_test >= tau_1e2).astype(int)

    tpr_1e3 = float(np.mean(pred_1e3[atk])) if np.any(atk) else 0.0
    fpr_1e3 = float(np.mean(pred_1e3[ben])) if np.any(ben) else 0.0
    tpr_1e2 = float(np.mean(pred_1e2[atk])) if np.any(atk) else 0.0
    fpr_1e2 = float(np.mean(pred_1e2[ben])) if np.any(ben) else 0.0

    ci_1e3 = cluster_bootstrap_fpr_ci(caps_test[ben], pred_1e3[ben], seed=42)
    ci_1e2 = cluster_bootstrap_fpr_ci(caps_test[ben], pred_1e2[ben], seed=42)

    iot_pred_1e2 = (scores_iot23 >= tau_1e2).astype(int)
    iot_fpr_1e2 = float(np.mean(iot_pred_1e2)) if len(iot_pred_1e2) > 0 else 0.0
    iot_ci_1e2 = cluster_bootstrap_fpr_ci(caps_iot23, iot_pred_1e2, seed=42)

    return {
        "auroc": auroc,
        "auprc": auprc,
        "tau_evt_1e3": tau_1e3,
        "tau_evt_1e2": tau_1e2,
        "tpr_evt_1e3": tpr_1e3,
        "fpr_evt_1e3": fpr_1e3,
        "fpr_1e3_boot_low": ci_1e3[0],
        "fpr_1e3_boot_high": ci_1e3[1],
        "tpr_evt_1e2": tpr_1e2,
        "fpr_evt_1e2": fpr_1e2,
        "fpr_1e2_boot_low": ci_1e2[0],
        "fpr_1e2_boot_high": ci_1e2[1],
        "oracle_tpr_at_fpr_1e2": oracle_tpr_at_fpr(y_test, scores_test, 0.01),
        "iot23_fpr_evt_1e2": iot_fpr_1e2,
        "iot23_fpr_1e2_boot_low": iot_ci_1e2[0],
        "iot23_fpr_1e2_boot_high": iot_ci_1e2[1],
    }


def run_real_drift_replay(
    scores_cal_k16: np.ndarray,
    df_val: pd.DataFrame,
    scores_val_k16: np.ndarray,
    df_iot23: pd.DataFrame,
    scores_iot23_k16: np.ndarray,
    tau_init: float,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """RQ4b: Offline drift & poisoning replay using REAL extracted flow scores and IATs."""
    val_ben = df_val["is_attack"].to_numpy(dtype=int) == 0
    val_atk = df_val["is_attack"].to_numpy(dtype=int) == 1
    anchor_benign = scores_cal_k16.copy()

    # Canary DEV-like high-anomaly probes constructed from validation high-rate outlier scores
    # (strictly disjoint from TQH-C2 test split!)
    val_c2_scores = scores_val_k16[val_atk]
    if len(val_c2_scores) >= 20 and float(np.median(val_c2_scores)) > tau_init:
        canary_scores = val_c2_scores.copy()
    else:
        canary_scores = np.clip(anchor_benign * 3.5 + tau_init * 1.5, tau_init * 1.25, 2.0)

    # Helper to extract flow mean IAT in ms from log_iat_0..3
    def _flow_iat_ms(sub: pd.DataFrame) -> np.ndarray:
        vals = sub["mean_log_iat"].to_numpy(dtype=np.float64) * 7.0
        return np.maximum(1.0, (10.0**vals - 1.0) / 1000.0)

    val_ben_df = df_val[val_ben].reset_index(drop=True)
    val_ben_s = scores_val_k16[val_ben]
    val_ben_iat = _flow_iat_ms(val_ben_df)

    iot_s = scores_iot23_k16
    iot_iat = _flow_iat_ms(df_iot23)

    devices = ["iot-dev-01", "iot-dev-02", "iot-dev-03", "iot-dev-04"]
    rng = np.random.default_rng(42)

    # Build 3 real-feature replay scenarios (12 windows each):
    # 1) Real_Benign_CrossDomain_Shift: windows 0..3 = TQH-C2 validation benign; windows 4..11 = real IoT-23 benign flows
    # 2) Real_SingleDevice_Poisoning: windows 0..11 = real TQH-C2 benign across 3 devices + 1 compromised device injecting escalating C2/poison scores
    # 3) Real_Coordinated_Poisoning: windows 0..11 = 3 of 4 devices injecting high-score poisoning (defeats G2; tests G4 + bounded step)
    scenarios_windows: Dict[str, List[List[Dict[str, Any]]]] = {
        "Real_S1_Benign_IoT23_Shift": [],
        "Real_S3_SingleDevice_Poison": [],
        "Real_S4_Coordinated_Poison": [],
    }

    for w in range(12):
        # Scenario 1: Benign shift from TQH-C2 benign -> real IoT-23 benign
        win1 = []
        for d_idx, dev in enumerate(devices):
            if w < 4:
                idxs = rng.choice(len(val_ben_s), size=20, replace=True)
                for ii in idxs:
                    win1.append(
                        {"device_id": dev, "score": float(val_ben_s[ii]), "iat_ms": float(val_ben_iat[ii]), "is_clean_benign": True}
                    )
            else:
                # Sample chronologically from real IoT-23 flows
                start_i = ((w - 4) * 80 + d_idx * 20) % max(1, len(iot_s) - 20)
                for off in range(20):
                    pos = (start_i + off) % len(iot_s)
                    win1.append({"device_id": dev, "score": float(iot_s[pos]), "iat_ms": float(iot_iat[pos]), "is_clean_benign": True})
        scenarios_windows["Real_S1_Benign_IoT23_Shift"].append(win1)

        # Scenario 3: Single-device gradual poisoning on real TQH-C2 benign background
        win3 = []
        for dev in devices:
            if dev == "iot-dev-01" and w >= 3:
                scale = 1.2 + 0.35 * (w - 2)
                for _ii in range(20):
                    win3.append(
                        {
                            "device_id": dev,
                            "score": float(tau_init * scale + 0.002),
                            "iat_ms": 30000.0 + float(rng.normal(0.0, 900.0)),  # 30s periodic C2-like
                            "is_clean_benign": False,
                        }
                    )
            else:
                idxs = rng.choice(len(val_ben_s), size=20, replace=True)
                for ii in idxs:
                    win3.append(
                        {"device_id": dev, "score": float(val_ben_s[ii]), "iat_ms": float(val_ben_iat[ii]), "is_clean_benign": True}
                    )
        scenarios_windows["Real_S3_SingleDevice_Poison"].append(win3)

        # Scenario 4: Coordinated 3/4-device non-periodic poisoning on real benign background
        win4 = []
        for dev in devices:
            if dev in {"iot-dev-01", "iot-dev-02", "iot-dev-03"} and w >= 3:
                scale = 1.4 + 0.45 * (w - 2)
                idxs = rng.choice(len(val_ben_s), size=20, replace=True)
                for ii in idxs:
                    win4.append(
                        {
                            "device_id": dev,
                            "score": float(tau_init * scale + 0.004),
                            "iat_ms": float(val_ben_iat[ii]),  # mimics real benign aperiodic IATs (bypasses G3!)
                            "is_clean_benign": False,
                        }
                    )
            else:
                idxs = rng.choice(len(val_ben_s), size=20, replace=True)
                for ii in idxs:
                    win4.append(
                        {"device_id": dev, "score": float(val_ben_s[ii]), "iat_ms": float(val_ben_iat[ii]), "is_clean_benign": True}
                    )
        scenarios_windows["Real_S4_Coordinated_Poison"].append(win4)

    methods = [
        ("static", "static", GuardConfig(target_fpr=0.01)),
        ("plain_adwin_recalib", "plain_adwin_recalib", GuardConfig(target_fpr=0.01)),
        ("plain_adwin_retrain", "plain_adwin_retrain", GuardConfig(target_fpr=0.01)),
        ("guarded_G1_G4", "guarded", GuardConfig(target_fpr=0.01)),
        ("no_G2", "guarded", GuardConfig(target_fpr=0.01, enable_g2=False)),
        ("no_G4", "guarded", GuardConfig(target_fpr=0.01, enable_g4=False)),
    ]

    rows = []
    traces: Dict[str, Dict[str, List[Dict[str, Any]]]] = {k: {} for k in scenarios_windows}
    for scen_name, win_list in scenarios_windows.items():
        for m_name, m_mode, g_cfg in methods:
            guard = PoisoningAwareDriftGuard(
                device_class="iot_gateway_pool",
                class_devices=devices,
                initial_threshold=float(tau_init),
                anchor_benign_scores=anchor_benign,
                canary_dev_attack_scores=canary_scores,
                config=g_cfg,
            )
            tr = []
            post_fprs = []
            post_canary_tprs = []
            accepted = 0
            rejected = 0
            for w_i, wevents in enumerate(win_list):
                res = guard.evaluate_window(wevents, mode=m_mode)
                cur_t = guard.threshold
                clean_s = np.array([e["score"] for e in wevents if e["is_clean_benign"]], dtype=np.float64)
                fpr_w = float(np.mean(clean_s > cur_t)) if len(clean_s) > 0 else 0.0
                tpr_w = float(np.mean(canary_scores > cur_t))
                if res["adapted"]:
                    accepted += 1
                if str(res["status"]).startswith("REJECTED_"):
                    rejected += 1
                if w_i >= 5:
                    post_fprs.append(fpr_w)
                    post_canary_tprs.append(tpr_w)
                tr.append(
                    {
                        "window": w_i,
                        "threshold": round(cur_t, 6),
                        "clean_benign_fpr": round(fpr_w, 4),
                        "canary_tpr": round(tpr_w, 4),
                        "status": res["status"],
                    }
                )
            traces[scen_name][m_name] = tr
            rows.append(
                {
                    "evidence_type": "REAL PUBLIC DATA (offline feature replay)",
                    "scenario": scen_name,
                    "method": m_name,
                    "initial_threshold": round(float(tau_init), 6),
                    "final_threshold": round(float(guard.threshold), 6),
                    "post_shift_clean_benign_fpr": round(float(np.mean(post_fprs)), 4),
                    "post_shift_canary_tpr": round(float(np.mean(post_canary_tprs)), 4),
                    "updates_accepted": accepted,
                    "guard_rejections": rejected,
                }
            )
    return pd.DataFrame(rows), traces


def render_real_figures(
    fig_dir: str,
    df_test: pd.DataFrame,
    seed42_scores: Dict[int, np.ndarray],
    main_df: pd.DataFrame,
    delay_df: pd.DataFrame,
    calib_df: pd.DataFrame,
    drift_traces: Dict[str, Dict[str, List[Dict[str, Any]]]],
    cell_breakdown_df: pd.DataFrame,
) -> None:
    os.makedirs(fig_dir, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "axes.titlesize": 11, "axes.labelsize": 10})

    # Fig 1: ROC & PR per checkpoint (k=4, 8, 16) on TQH-C2 D test split
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.6))
    colors = {4: PALETTE["blue"], 8: PALETTE["orange"], 16: PALETTE["green"]}
    for k in CHECKPOINTS:
        reach = df_test["raw_valid_len"].to_numpy(dtype=int) >= k
        yk = df_test["is_attack"].to_numpy(dtype=int)[reach]
        sk = seed42_scores[k][reach]
        fpr, tpr, _ = roc_curve(yk, sk)
        prec, rec, _ = precision_recall_curve(yk, sk)
        sub_m = main_df[(main_df["model"] == "Autoencoder_INT8") & (main_df["checkpoint_k"] == k) & (main_df["subset"] == "reach_k")]
        m_auroc = float(sub_m["auroc_mean"].iloc[0]) if len(sub_m) > 0 else float(auc(fpr, tpr))
        s_auroc = float(sub_m["auroc_std"].iloc[0]) if len(sub_m) > 0 else 0.0
        m_auprc = float(sub_m["auprc_mean"].iloc[0]) if len(sub_m) > 0 else float(auc(rec, prec))
        ax1.plot(fpr, tpr, color=colors[k], lw=2.0, label=f"k={k} (n={int(reach.sum())}, AUROC={m_auroc:.3f}±{s_auroc:.3f})")
        ax2.plot(rec, prec, color=colors[k], lw=2.0, label=f"k={k} (n={int(reach.sum())}, AUPRC={m_auprc:.3f})")
    ax1.plot([0, 1], [0, 1], "--", color="gray", lw=1.0, label="Chance (0.500)")
    ax1.set_xlabel("False Positive Rate (Benign Test Captures)")
    ax1.set_ylabel("True Positive Rate (Unseen Merlin C2)")
    ax1.set_title("TQH-C2 D Offline ROC per Checkpoint (Real Public Data)")
    ax1.legend(loc="lower right", fontsize=8)
    ax1.grid(True, ls=":", alpha=0.6)
    ax2.set_xlabel("Recall (TPR)")
    ax2.set_ylabel("Precision")
    ax2.set_title("TQH-C2 D Offline Precision-Recall per Checkpoint")
    ax2.legend(loc="best", fontsize=8)
    ax2.grid(True, ls=":", alpha=0.6)
    fig.tight_layout()
    p1 = os.path.join(fig_dir, "fig1_real_roc_pr_checkpoints.png")
    fig.savefig(p1, dpi=160)
    plt.close(fig)
    with open(p1.replace(".png", ".caption.txt"), "w", encoding="utf-8") as f:
        f.write(
            "REAL PUBLIC DATA (Offline Evaluation — TQH-C2 v1.2.0 Testbed D, CC BY 4.0).\n"
            f"Capture-disjoint test split (4 captures: D_i30_j70, D_i300_j70, D_i1800_j30, D_i3600_j0; total n={len(df_test)} flows). "
            "Curves show seed-42 INT8 Autoencoder trajectories; legend reports 5-seed mean±SD (seeds 42–46) trained strictly on benign flows.\n"
        )

    # Fig 2: Progressive [4,8,16] vs Single Checkpoint Detection vs Payload Packets Before Verdict
    fig, ax = plt.subplots(figsize=(7.4, 4.8))
    ovr = delay_df[delay_df["slice"] == "overall"]
    sing = ovr[ovr["scheme"].isin(["single_k4", "single_k8", "single_k16"])]
    prog = ovr[ovr["scheme"].str.startswith("progressive_")]
    ax.plot(
        sing["mean_c2_packets_leaked"],
        sing["tpr_mean"],
        "o--",
        color=PALETTE["blue"],
        lw=2,
        markersize=8,
        label="Single Checkpoint (fixed k)",
    )
    for _, r in sing.iterrows():
        ax.annotate(
            str(r["scheme"]),
            (float(r["mean_c2_packets_leaked"]), float(r["tpr_mean"])),
            textcoords="offset points",
            xytext=(6, -10),
            fontsize=8,
        )
    ax.scatter(
        prog["mean_c2_packets_leaked"],
        prog["tpr_mean"],
        marker="D",
        s=95,
        color=PALETTE["vermillion"],
        zorder=5,
        label="Progressive [4, 8, 16]",
    )
    for _, r in prog.iterrows():
        ax.annotate(
            str(r["scheme"]),
            (float(r["mean_c2_packets_leaked"]), float(r["tpr_mean"])),
            textcoords="offset points",
            xytext=(6, 6),
            fontsize=8,
            color=PALETTE["vermillion"],
        )
    ax.set_xlabel("Mean Payload Packets Transmitted Before Verdict on C2 Flows")
    ax.set_ylabel("C2 Detection Rate (TPR at Target FPR=0.01)")
    ax.set_title("RQ2: Detection Rate vs. Payload Packets Before Verdict (TQH-C2 D)")
    ax.set_ylim(-0.05, 1.05)
    ax.grid(True, ls=":", alpha=0.6)
    ax.legend(loc="best", fontsize=8.5)
    fig.tight_layout()
    p2 = os.path.join(fig_dir, "fig2_real_progressive_delay_pareto.png")
    fig.savefig(p2, dpi=160)
    plt.close(fig)
    with open(p2.replace(".png", ".caption.txt"), "w", encoding="utf-8") as f:
        f.write(
            "REAL PUBLIC DATA (TQH-C2 Testbed D capture-disjoint test split, seeds 42–46, target FPR=0.01).\n"
            "Comparison of single fixed checkpoints (k=4, 8, 16) against progressive [4, 8, 16] early-drop schemes on unseen Merlin HTTP/2-over-TLS C2 flows.\n"
        )

    # Fig 3: Threshold Calibration (Target vs Achieved Benign FPR at k=16)
    fig, ax = plt.subplots(figsize=(7.2, 4.8))
    c16 = calib_df[calib_df["checkpoint_k"] == 16].sort_values("target_fpr")
    tx = c16["target_fpr"].to_numpy(dtype=float)
    eps = 1e-5
    ax.plot(tx, tx, "--", color=PALETTE["black"], lw=1.5, label="Ideal (Achieved = Target)")
    ax.plot(tx, np.maximum(eps, c16["tqh_evt_fpr_mean"]), "o-", color=PALETTE["blue"], lw=2.0, label="EVT (POT/GPD)")
    ax.plot(tx, np.maximum(eps, c16["tqh_conformal_fpr_mean"]), "s-", color=PALETTE["green"], lw=2.0, label="Split-Conformal")
    ax.plot(tx, np.maximum(eps, c16["tqh_3sigma_fpr_mean"]), "^-", color=PALETTE["vermillion"], lw=2.0, label="Mean + 3σ")
    if len(c16) > 0:
        min_a = float(c16["conformal_min_alpha"].iloc[0])
        ax.axvline(min_a, color=PALETTE["purple"], ls=":", lw=1.8, label=f"Conformal floor 1/(n_cal+1)={min_a:.5f}")
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Target False Positive Rate (α)")
    ax.set_ylabel("Achieved Benign FPR on Held-Out TQH-C2 Test (floored at 1e-5)")
    ax.set_title("RQ3: Threshold Calibration on Held-Out Real Benign Captures (k=16)")
    ax.legend(loc="best", fontsize=8)
    ax.grid(True, which="both", ls=":", alpha=0.6)
    fig.tight_layout()
    p3 = os.path.join(fig_dir, "fig3_real_threshold_calibration.png")
    fig.savefig(p3, dpi=160)
    plt.close(fig)
    with open(p3.replace(".png", ".caption.txt"), "w", encoding="utf-8") as f:
        f.write(
            "REAL PUBLIC DATA (TQH-C2 Testbed D calibration captures D_i30_j30, D_i1800_j70, D_i3600_j70 -> held-out test captures, seeds 42–46, k=16).\n"
            "Achieved benign FPR vs target alpha for POT/GPD EVT, distribution-free split-conformal, and fixed mean+3sigma thresholds (95% CIs in results_threshold_calibration.csv via B=1000 capture-level bootstrap).\n"
        )

    # Fig 4: Real-Feature Drift & Poisoning Replay Trajectories (RQ4b)
    fig, axes = plt.subplots(1, 3, figsize=(13.8, 4.3))
    specs = [
        ("Real_S1_Benign_IoT23_Shift", "Real Benign Shift (TQH->IoT-23)\nClean Benign FPR ↓", "clean_benign_fpr"),
        ("Real_S3_SingleDevice_Poison", "Single-Device Poisoning\nCanary TPR ↑", "canary_tpr"),
        ("Real_S4_Coordinated_Poison", "Coordinated 3/4 Poisoning\nCanary TPR ↑", "canary_tpr"),
    ]
    for ax, (skey, stitle, mcol) in zip(axes, specs):
        for m_name, col, ls in [
            ("static", PALETTE["vermillion"], "--"),
            ("plain_adwin_retrain", PALETTE["orange"], ":"),
            ("guarded_G1_G4", PALETTE["blue"], "-"),
        ]:
            tr = drift_traces[skey][m_name]
            ax.plot([x["window"] for x in tr], [x[mcol] for x in tr], ls=ls, marker="o", markersize=3.8, color=col, lw=2.0, label=m_name)
        ax.set_title(stitle, fontsize=9.5)
        ax.set_xlabel("Evaluation Window")
        ax.set_ylabel(mcol.replace("_", " ").title())
        ax.set_ylim(-0.05, 1.08)
        ax.grid(True, ls=":", alpha=0.6)
        ax.legend(loc="best", fontsize=8)
    fig.tight_layout()
    p4 = os.path.join(fig_dir, "fig4_real_cross_domain_and_drift_replay.png")
    fig.savefig(p4, dpi=160)
    plt.close(fig)
    with open(p4.replace(".png", ".caption.txt"), "w", encoding="utf-8") as f:
        f.write(
            "REAL PUBLIC DATA (Offline Replay of Real Extracted Features — TQH-C2 D validation benign + Aposemat IoT-23 benign captures 4-1, 5-1, 7-1, seed 42, k=16).\n"
            "Comparison of static threshold, unguarded ADWIN retraining, and PoisoningAwareDriftGuard (G1-G4 + bounded step) across benign domain shift and poisoning streams.\n"
        )

    # Fig 5: Per-Interval / Jitter Test Breakdown (AE INT8 vs SlowC2Tracker)
    fig, ax = plt.subplots(figsize=(8.0, 4.6))
    labels = [f"{int(r['interval_s'])}s / j{int(r['jitter_pct'])}%" for _, r in cell_breakdown_df.iterrows()]
    xpos = np.arange(len(labels))
    w = 0.26
    ax.bar(xpos - w, cell_breakdown_df["ae_k16_auroc"], width=w, color=PALETTE["blue"], label="AE INT8 k=16 AUROC")
    ax.bar(xpos, cell_breakdown_df["ae_k16_tpr_1e2"], width=w, color=PALETTE["green"], label="AE INT8 k=16 TPR@0.01")
    ax.bar(xpos + w, cell_breakdown_df["tracker_tpr"], width=w, color=PALETTE["orange"], label="SlowC2Tracker Recall")
    ax.set_xticks(xpos)
    ax.set_xticklabels(labels)
    ax.set_ylim(0.0, 1.08)
    ax.set_xlabel("Held-Out Test Capture (Beacon Interval / Jitter)")
    ax.set_ylabel("Metric Value")
    ax.set_title("Per-Capture Detection Breakdown: Early-Packet AE vs. Host-Pair Periodicity")
    ax.legend(loc="best", fontsize=8.5)
    ax.grid(True, axis="y", ls=":", alpha=0.6)
    fig.tight_layout()
    p5 = os.path.join(fig_dir, "fig5_real_interval_jitter_breakdown.png")
    fig.savefig(p5, dpi=160)
    plt.close(fig)
    with open(p5.replace(".png", ".caption.txt"), "w", encoding="utf-8") as f:
        f.write(
            "REAL PUBLIC DATA (TQH-C2 Testbed D held-out test captures: D_i30_j70, D_i300_j70, D_i1800_j30, D_i3600_j0; seeds 42–46 mean for AE INT8).\n"
            "Illustrates complementarity and limits: SlowC2Tracker requires >=8 connections and therefore achieves 0 recall on 1800s and 3600s captures within ~1.2h windows, whereas per-flow k=16 scoring inspects each connection independently.\n"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute pre-registered Phase 4 real-data offline experiments")
    parser.add_argument("--epochs", type=int, default=50)
    args = parser.parse_args()

    t_start = time.perf_counter()
    data_root = get_data_root()
    proc_dir = os.path.join(data_root, "processed")
    ev_dir = os.path.join(REPO_DIR, "demo", "evidence", "real")
    fig_dir = os.path.join(REPO_DIR, "demo", "figures", "real")
    art_dir = os.path.join(REPO_DIR, "artifacts", "models_v1")
    work_models_dir = os.path.join(REPO_DIR, "results", "exp_p10_real_models")
    os.makedirs(ev_dir, exist_ok=True)
    os.makedirs(fig_dir, exist_ok=True)
    os.makedirs(art_dir, exist_ok=True)
    os.makedirs(work_models_dir, exist_ok=True)

    train_pq = os.path.join(proc_dir, "tqh_c2_d_train.parquet")
    calib_pq = os.path.join(proc_dir, "tqh_c2_d_calib.parquet")
    val_pq = os.path.join(proc_dir, "tqh_c2_d_val.parquet")
    test_pq = os.path.join(proc_dir, "tqh_c2_d_test.parquet")
    iot_pq = os.path.join(proc_dir, "iot23_benign_flows.parquet")

    if not all(os.path.exists(p) for p in (train_pq, calib_pq, val_pq, test_pq, iot_pq)):
        print(f"[ERROR] Missing processed Parquet files under {proc_dir}; run datasets/extract_real_flows_p10.py first.", file=sys.stderr)
        return 1

    # Load train, calibration, validation directly; load held-out TEST splits strictly once via load_test_split (Rule R5)!
    df_train = pd.read_parquet(train_pq)
    df_calib = pd.read_parquet(calib_pq)
    df_val = pd.read_parquet(val_pq)
    df_test = load_test_split(test_pq, purpose="P10.4_preregistered_v1_offline_eval_tqh_c2_d")
    df_iot23 = load_test_split(iot_pq, purpose="P10.4_preregistered_v1_cross_domain_benign_iot23")

    assert (df_train["is_attack"] == 0).all() and (df_calib["is_attack"] == 0).all()
    df_val_ben = df_val[df_val["is_attack"] == 0].reset_index(drop=True)

    print(
        f"[*] Loaded splits: train={len(df_train)} (benign), calib={len(df_calib)} (benign), "
        f"val_benign={len(df_val_ben)}, test={len(df_test)} (C2={int((df_test['is_attack'] == 1).sum())}, "
        f"benign={int((df_test['is_attack'] == 0).sum())}), iot23_benign={len(df_iot23)}",
        flush=True,
    )

    y_test_all = df_test["is_attack"].to_numpy(dtype=int)
    caps_test_all = df_test["session_id"].astype(str).to_numpy()
    caps_iot23_all = (
        df_iot23["subcapture_id"].astype(str).to_numpy()
        if "subcapture_id" in df_iot23.columns
        else df_iot23["session_id"].astype(str).to_numpy()
    )

    per_seed_main: List[Dict[str, Any]] = []
    per_seed_ablation: List[Dict[str, Any]] = []
    per_seed_calib: List[Dict[str, Any]] = []
    per_seed_prog_delay: List[Dict[str, Any]] = []

    seed42_scores_all: Dict[int, np.ndarray] = {}
    seed42_cal_scores_k16: Optional[np.ndarray] = None
    seed42_val_scores_k16: Optional[np.ndarray] = None
    seed42_iot_scores_k16: Optional[np.ndarray] = None
    seed42_tau_k16_1e2: float = 0.05
    seed42_artifact_manifest: Dict[str, Any] = {}

    # Precompute deterministic SlowC2Tracker baseline on test & IoT-23
    tracker_scores_test, tracker_flags_test, tracker_delays_s = score_slow_c2_tracker_on_df(df_test)
    tracker_scores_cal, _, _ = score_slow_c2_tracker_on_df(df_calib)
    tracker_scores_iot, tracker_flags_iot, _ = score_slow_c2_tracker_on_df(df_iot23)

    for k in CHECKPOINTS:
        reach_tr = df_train["raw_valid_len"].to_numpy(dtype=int) >= k
        reach_ca = df_calib["raw_valid_len"].to_numpy(dtype=int) >= k
        reach_va = df_val_ben["raw_valid_len"].to_numpy(dtype=int) >= k
        reach_te = df_test["raw_valid_len"].to_numpy(dtype=int) >= k
        reach_io = df_iot23["raw_valid_len"].to_numpy(dtype=int) >= k

        X_tr_all, _, feat_cols_k = extract_matrix_from_df(df_train, early_n=k)
        X_ca_all, _, _ = extract_matrix_from_df(df_calib, early_n=k)
        X_va_all, _, _ = extract_matrix_from_df(df_val_ben, early_n=k)
        X_val_full, _, _ = extract_matrix_from_df(df_val, early_n=k)
        X_te_all, _, _ = extract_matrix_from_df(df_test, early_n=k)
        X_io_all, _, _ = extract_matrix_from_df(df_iot23, early_n=k)

        X_tr = X_tr_all[reach_tr]
        X_ca = X_ca_all[reach_ca]
        X_va = X_va_all[reach_va]
        X_te_reach = X_te_all[reach_te]
        y_te_reach = y_test_all[reach_te]
        caps_te_reach = caps_test_all[reach_te]
        X_io_reach = X_io_all[reach_io]
        caps_io_reach = caps_iot23_all[reach_io]

        # Deterministic baselines at checkpoint k: OneClassSVM, PacketSizeStatsThreshold, SlowC2TrackerAlone
        scaler_svm = StandardScaler().fit(X_tr)
        ocsvm = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale")
        ocsvm.fit(scaler_svm.transform(X_tr))
        svm_cal = -ocsvm.decision_function(scaler_svm.transform(X_ca))
        svm_te_r = -ocsvm.decision_function(scaler_svm.transform(X_te_reach))
        svm_te_a = -ocsvm.decision_function(scaler_svm.transform(X_te_all))
        svm_io_r = -ocsvm.decision_function(scaler_svm.transform(X_io_reach))

        # PacketSizeStatsThreshold: mean squared z-score on size_* + bytes_up/down + first_payload_size
        sz_idx = [i for i, c in enumerate(feat_cols_k) if c.startswith("size_") or c in ("bytes_up", "bytes_down", "first_payload_size")]
        sz_mu = np.mean(X_tr[:, sz_idx], axis=0)
        sz_sd = np.maximum(1e-4, np.std(X_tr[:, sz_idx], axis=0))
        psz_cal = np.mean(((X_ca[:, sz_idx] - sz_mu) / sz_sd) ** 2, axis=1)
        psz_te_r = np.mean(((X_te_reach[:, sz_idx] - sz_mu) / sz_sd) ** 2, axis=1)
        psz_te_a = np.mean(((X_te_all[:, sz_idx] - sz_mu) / sz_sd) ** 2, axis=1)
        psz_io_r = np.mean(((X_io_reach[:, sz_idx] - sz_mu) / sz_sd) ** 2, axis=1)

        for det_name, s_cal, s_tr_r, s_tr_a, s_io_r in [
            ("OneClassSVM", svm_cal, svm_te_r, svm_te_a, svm_io_r),
            ("PacketSizeStatsThreshold", psz_cal, psz_te_r, psz_te_a, psz_io_r),
        ]:
            m_r = evaluate_detector_metrics(y_te_reach, caps_te_reach, s_cal, s_tr_r, s_io_r, caps_io_reach)
            m_a = evaluate_detector_metrics(y_test_all, caps_test_all, s_cal, s_tr_a, s_io_r, caps_io_reach)
            per_seed_main.append({"seed": 42, "deterministic": True, "model": det_name, "checkpoint_k": k, "subset": "reach_k", **m_r})
            per_seed_main.append(
                {"seed": 42, "deterministic": True, "model": det_name, "checkpoint_k": k, "subset": "all_flows_masked", **m_a}
            )

        # SlowC2TrackerAlone recorded at k (host-pair periodicity is independent of k, evaluated identically)
        trk_auroc_r = float(roc_auc_score(y_te_reach, tracker_scores_test[reach_te])) if len(np.unique(y_te_reach)) > 1 else 0.5
        trk_prec_r, trk_rec_r, _ = precision_recall_curve(y_te_reach, tracker_scores_test[reach_te])
        trk_tpr_r = float(np.mean(tracker_flags_test[reach_te][y_te_reach == 1]))
        trk_fpr_r = float(np.mean(tracker_flags_test[reach_te][y_te_reach == 0]))
        trk_ci_r = cluster_bootstrap_fpr_ci(caps_te_reach[y_te_reach == 0], tracker_flags_test[reach_te][y_te_reach == 0], seed=42)
        trk_iot_fpr = float(np.mean(tracker_flags_iot)) if len(tracker_flags_iot) > 0 else 0.0
        trk_iot_ci = cluster_bootstrap_fpr_ci(caps_iot23_all, tracker_flags_iot, seed=42)
        per_seed_main.append(
            {
                "seed": 42,
                "deterministic": True,
                "model": "SlowC2TrackerAlone",
                "checkpoint_k": k,
                "subset": "reach_k",
                "auroc": trk_auroc_r,
                "auprc": float(auc(trk_rec_r, trk_prec_r)),
                "tau_evt_1e3": 0.65,
                "tau_evt_1e2": 0.65,
                "tpr_evt_1e3": trk_tpr_r,
                "fpr_evt_1e3": trk_fpr_r,
                "fpr_1e3_boot_low": trk_ci_r[0],
                "fpr_1e3_boot_high": trk_ci_r[1],
                "tpr_evt_1e2": trk_tpr_r,
                "fpr_evt_1e2": trk_fpr_r,
                "fpr_1e2_boot_low": trk_ci_r[0],
                "fpr_1e2_boot_high": trk_ci_r[1],
                "oracle_tpr_at_fpr_1e2": oracle_tpr_at_fpr(y_te_reach, tracker_scores_test[reach_te], 0.01),
                "iot23_fpr_evt_1e2": trk_iot_fpr,
                "iot23_fpr_1e2_boot_low": trk_iot_ci[0],
                "iot23_fpr_1e2_boot_high": trk_iot_ci[1],
            }
        )

        # Stochastic models across SEEDS = (42..46)
        for sd in SEEDS:
            random.seed(sd)
            np.random.seed(sd)
            torch.manual_seed(sd)

            # 1. Primary Autoencoder (FP32 + INT8)
            ae_k, _ = train_autoencoder(X_tr, X_va, input_dim=X_tr.shape[1], epochs=args.epochs, batch_size=64, seed=sd)
            fp32_p = os.path.join(work_models_dir, f"ae_k{k}_s{sd}_fp32.onnx")
            int8_p = os.path.join(work_models_dir, f"ae_k{k}_s{sd}_int8.onnx")
            export_to_onnx(ae_k, X_tr.shape[1], fp32_p)
            quantize_to_int8(fp32_p, int8_p)
            qinfo = compare_fp32_int8(fp32_p, int8_p, X_tr.shape[1], X_ca) if sd == 42 else {}

            s_cal_fp32 = score_onnx_model(fp32_p, X_ca)
            s_te_r_fp32 = score_onnx_model(fp32_p, X_te_reach)
            s_te_a_fp32 = score_onnx_model(fp32_p, X_te_all)
            s_io_r_fp32 = score_onnx_model(fp32_p, X_io_reach)

            s_cal_int8 = score_onnx_model(int8_p, X_ca)
            s_te_r_int8 = score_onnx_model(int8_p, X_te_reach)
            s_te_a_int8 = score_onnx_model(int8_p, X_te_all)
            s_io_r_int8 = score_onnx_model(int8_p, X_io_reach)
            s_io_a_int8 = score_onnx_model(int8_p, X_io_all)

            for m_label, sc_c, sc_tr, sc_ta, sc_ir in [
                ("Autoencoder_FP32", s_cal_fp32, s_te_r_fp32, s_te_a_fp32, s_io_r_fp32),
                ("Autoencoder_INT8", s_cal_int8, s_te_r_int8, s_te_a_int8, s_io_r_int8),
            ]:
                mr = evaluate_detector_metrics(y_te_reach, caps_te_reach, sc_c, sc_tr, sc_ir, caps_io_reach)
                ma = evaluate_detector_metrics(y_test_all, caps_test_all, sc_c, sc_ta, sc_ir, caps_io_reach)
                per_seed_main.append({"seed": sd, "deterministic": False, "model": m_label, "checkpoint_k": k, "subset": "reach_k", **mr})
                per_seed_main.append(
                    {"seed": sd, "deterministic": False, "model": m_label, "checkpoint_k": k, "subset": "all_flows_masked", **ma}
                )

            # Save seed 42 INT8 models & thresholds to artifacts/models_v1/
            if sd == 42:
                seed42_scores_all[k] = s_te_a_int8
                shutil.copy2(int8_p, os.path.join(art_dir, f"ae_ckpt_k{k}_int8.onnx"))
                shutil.copy2(fp32_p, os.path.join(art_dir, f"ae_ckpt_k{k}_fp32.onnx"))
                np.save(os.path.join(art_dir, f"calib_scores_k{k}.npy"), s_cal_int8)
                evt1e3 = fit_evt_threshold(s_cal_int8, 0.001)
                evt1e2 = fit_evt_threshold(s_cal_int8, 0.01)
                seed42_artifact_manifest[str(k)] = {
                    "checkpoint_k": k,
                    "input_dim": int(X_tr.shape[1]),
                    "onnx_int8_file": f"ae_ckpt_k{k}_int8.onnx",
                    "onnx_fp32_file": f"ae_ckpt_k{k}_fp32.onnx",
                    "calib_scores_file": f"calib_scores_k{k}.npy",
                    "tau_evt_1e3": float(evt1e3["threshold"]),
                    "tau_evt_1e2": float(evt1e2["threshold"]),
                    "tau_equal_1e3": float(fit_evt_threshold(s_cal_int8, 0.001 / 3.0)["threshold"]),
                    "tau_equal_1e2": float(fit_evt_threshold(s_cal_int8, 0.01 / 3.0)["threshold"]),
                    "tau_front_1e2": float(
                        fit_evt_threshold(s_cal_int8, 0.01 * (0.5 if k == 4 else (0.3 if k == 8 else 0.2)))["threshold"]
                    ),
                    "quantization": qinfo,
                    "train_feature_mean": [round(float(x), 6) for x in np.mean(X_tr, axis=0)],
                    "train_feature_std": [round(float(x), 6) for x in np.std(X_tr, axis=0)],
                }
                if k == 16:
                    seed42_cal_scores_k16 = s_cal_int8
                    seed42_val_scores_k16 = score_onnx_model(int8_p, X_val_full)
                    seed42_iot_scores_k16 = s_io_a_int8
                    seed42_tau_k16_1e2 = float(evt1e2["threshold"])

            # 2. Baseline: IsolationForest
            iforest = IsolationForest(n_estimators=100, contamination="auto", random_state=sd, n_jobs=2)
            iforest.fit(X_tr)
            if_cal = -iforest.score_samples(X_ca)
            if_tr = -iforest.score_samples(X_te_reach)
            if_ta = -iforest.score_samples(X_te_all)
            if_ir = -iforest.score_samples(X_io_reach)
            per_seed_main.append(
                {
                    "seed": sd,
                    "deterministic": False,
                    "model": "IsolationForest",
                    "checkpoint_k": k,
                    "subset": "reach_k",
                    **evaluate_detector_metrics(y_te_reach, caps_te_reach, if_cal, if_tr, if_ir, caps_io_reach),
                }
            )
            per_seed_main.append(
                {
                    "seed": sd,
                    "deterministic": False,
                    "model": "IsolationForest",
                    "checkpoint_k": k,
                    "subset": "all_flows_masked",
                    **evaluate_detector_metrics(y_test_all, caps_test_all, if_cal, if_ta, if_ir, caps_io_reach),
                }
            )

            # 3. Baseline: RandomScorer
            rng_s = np.random.default_rng(sd + 1000 * k)
            rnd_cal = rng_s.uniform(0.0, 1.0, size=len(X_ca))
            rnd_tr = rng_s.uniform(0.0, 1.0, size=len(X_te_reach))
            rnd_ta = rng_s.uniform(0.0, 1.0, size=len(X_te_all))
            rnd_ir = rng_s.uniform(0.0, 1.0, size=len(X_io_reach))
            per_seed_main.append(
                {
                    "seed": sd,
                    "deterministic": False,
                    "model": "RandomScorer",
                    "checkpoint_k": k,
                    "subset": "reach_k",
                    **evaluate_detector_metrics(y_te_reach, caps_te_reach, rnd_cal, rnd_tr, rnd_ir, caps_io_reach),
                }
            )
            per_seed_main.append(
                {
                    "seed": sd,
                    "deterministic": False,
                    "model": "RandomScorer",
                    "checkpoint_k": k,
                    "subset": "all_flows_masked",
                    **evaluate_detector_metrics(y_test_all, caps_test_all, rnd_cal, rnd_ta, rnd_ir, caps_io_reach),
                }
            )

            # 4. Ablations (evaluated across seeds)
            # 4a: Primary reference on all_flows_masked & reach_k
            base_a = evaluate_detector_metrics(y_test_all, caps_test_all, s_cal_int8, s_te_a_int8, s_io_r_int8, caps_io_reach)
            per_seed_ablation.append({"seed": sd, "checkpoint_k": k, "ablation": "full_AE_INT8_EVT_masked", **base_a})

            # 4b: ablation_no_mask (train on ALL train flows without mask, score on ALL test flows without mask)
            ae_nomask = EarlyFlowAutoencoder(input_dim=X_tr_all.shape[1], apply_flow_mask=False)
            torch.manual_seed(sd)
            opt_nm = torch.optim.Adam(ae_nomask.parameters(), lr=1e-3)
            xt_nm = torch.tensor(X_tr_all, dtype=torch.float32)
            ae_nomask.train()
            for _ep in range(min(30, args.epochs)):
                perm = torch.randperm(len(xt_nm))
                for bi in range(0, len(xt_nm), 64):
                    xb = xt_nm[perm[bi : bi + 64]]
                    opt_nm.zero_grad()
                    loss_nm = torch.mean((xb - ae_nomask(xb)) ** 2)
                    loss_nm.backward()
                    opt_nm.step()
            nm_fp32 = os.path.join(work_models_dir, f"ae_nomask_k{k}_s{sd}_fp32.onnx")
            nm_int8 = os.path.join(work_models_dir, f"ae_nomask_k{k}_s{sd}_int8.onnx")
            export_to_onnx(ae_nomask, X_tr_all.shape[1], nm_fp32)
            quantize_to_int8(nm_fp32, nm_int8)
            nm_cal = score_ae_unmasked_onnx(nm_int8, X_ca_all)
            nm_te = score_ae_unmasked_onnx(nm_int8, X_te_all)
            nm_io = score_ae_unmasked_onnx(nm_int8, X_io_all)
            per_seed_ablation.append(
                {
                    "seed": sd,
                    "checkpoint_k": k,
                    "ablation": "ablation_no_mask",
                    **evaluate_detector_metrics(y_test_all, caps_test_all, nm_cal, nm_te, nm_io, caps_iot23_all),
                }
            )

            # 4c: ablation_no_log_iat_norm
            X_tr_un = build_unnormalized_iat_matrix(df_train, k)[reach_tr]
            X_va_un = build_unnormalized_iat_matrix(df_val_ben, k)[reach_va]
            X_ca_un = build_unnormalized_iat_matrix(df_calib, k)[reach_ca]
            X_te_un = build_unnormalized_iat_matrix(df_test, k)
            X_io_un = build_unnormalized_iat_matrix(df_iot23, k)[reach_io]
            ae_un, _ = train_autoencoder(
                X_tr_un, X_va_un, input_dim=X_tr_un.shape[1], epochs=min(30, args.epochs), batch_size=64, seed=sd, apply_flow_mask=False
            )
            un_fp32 = os.path.join(work_models_dir, f"ae_unnorm_k{k}_s{sd}_fp32.onnx")
            un_int8 = os.path.join(work_models_dir, f"ae_unnorm_k{k}_s{sd}_int8.onnx")
            export_to_onnx(ae_un, X_tr_un.shape[1], un_fp32)
            quantize_to_int8(un_fp32, un_int8)
            un_cal = score_ae_unmasked_onnx(un_int8, X_ca_un)
            un_te = score_ae_unmasked_onnx(un_int8, X_te_un)
            un_io = score_ae_unmasked_onnx(un_int8, X_io_un)
            per_seed_ablation.append(
                {
                    "seed": sd,
                    "checkpoint_k": k,
                    "ablation": "ablation_no_log_iat_norm",
                    **evaluate_detector_metrics(y_test_all, caps_test_all, un_cal, un_te, un_io, caps_io_reach),
                }
            )

            # 4d & RQ3: Threshold calibration across target alphas (EVT vs Split-Conformal vs Mean+3Sigma)
            ben_te_scores = s_te_r_int8[y_te_reach == 0]
            atk_te_scores = s_te_r_int8[y_te_reach == 1]
            ben_te_caps = caps_te_reach[y_te_reach == 0]
            tau_3s = float(np.mean(s_cal_int8) + 3.0 * np.std(s_cal_int8))

            for alpha in (1e-4, 5e-4, 1e-3, 5e-3, 1e-2, 5e-2):
                evt_a = fit_evt_threshold(s_cal_int8, target_fpr=alpha)
                conf_a = compute_split_conformal_threshold(s_cal_int8, target_fpr=alpha)
                t_evt = float(evt_a["threshold"])
                t_cnf = float(conf_a["threshold"])

                fp_evt = (ben_te_scores >= t_evt).astype(int)
                fp_cnf = (ben_te_scores >= t_cnf).astype(int)
                fp_3s = (ben_te_scores >= tau_3s).astype(int)

                ci_e = cluster_bootstrap_fpr_ci(ben_te_caps, fp_evt, n_boot=500, seed=sd)
                ci_c = cluster_bootstrap_fpr_ci(ben_te_caps, fp_cnf, n_boot=500, seed=sd)
                cp_e = clopper_pearson_ci(int(fp_evt.sum()), len(fp_evt))

                per_seed_calib.append(
                    {
                        "seed": sd,
                        "checkpoint_k": k,
                        "n_calib": len(s_cal_int8),
                        "n_test_benign": len(ben_te_scores),
                        "target_fpr": alpha,
                        "conformal_valid_regime": bool(conf_a["valid_regime"]),
                        "conformal_min_alpha": float(conf_a["min_supported_alpha"]),
                        "tau_evt": t_evt,
                        "tau_conformal": t_cnf,
                        "tau_3sigma": tau_3s,
                        "tqh_evt_fpr": float(np.mean(fp_evt)),
                        "tqh_evt_tpr": float(np.mean(atk_te_scores >= t_evt)),
                        "tqh_evt_boot_low": ci_e[0],
                        "tqh_evt_boot_high": ci_e[1],
                        "tqh_evt_cp_low": round(cp_e[0], 6),
                        "tqh_evt_cp_high": round(cp_e[1], 6),
                        "tqh_conformal_fpr": float(np.mean(fp_cnf)),
                        "tqh_conformal_tpr": float(np.mean(atk_te_scores >= t_cnf)),
                        "tqh_conformal_boot_low": ci_c[0],
                        "tqh_conformal_boot_high": ci_c[1],
                        "tqh_3sigma_fpr": float(np.mean(fp_3s)),
                        "tqh_3sigma_tpr": float(np.mean(atk_te_scores >= tau_3s)),
                        "iot23_evt_fpr": float(np.mean(s_io_r_int8 >= t_evt)),
                        "iot23_conformal_fpr": float(np.mean(s_io_r_int8 >= t_cnf)),
                    }
                )
                if alpha == 0.01:
                    per_seed_ablation.append(
                        {
                            "seed": sd,
                            "checkpoint_k": k,
                            "ablation": "ablation_no_evt_conformal",
                            "auroc": base_a["auroc"],
                            "auprc": base_a["auprc"],
                            "tau_evt_1e3": float(compute_split_conformal_threshold(s_cal_int8, 0.001)["threshold"]),
                            "tau_evt_1e2": t_cnf,
                            "tpr_evt_1e3": float(
                                np.mean(atk_te_scores >= float(compute_split_conformal_threshold(s_cal_int8, 0.001)["threshold"]))
                            ),
                            "fpr_evt_1e3": float(
                                np.mean(ben_te_scores >= float(compute_split_conformal_threshold(s_cal_int8, 0.001)["threshold"]))
                            ),
                            "fpr_1e3_boot_low": 0.0,
                            "fpr_1e3_boot_high": 0.0,
                            "tpr_evt_1e2": float(np.mean(atk_te_scores >= t_cnf)),
                            "fpr_evt_1e2": float(np.mean(fp_cnf)),
                            "fpr_1e2_boot_low": ci_c[0],
                            "fpr_1e2_boot_high": ci_c[1],
                            "oracle_tpr_at_fpr_1e2": base_a["oracle_tpr_at_fpr_1e2"],
                            "iot23_fpr_evt_1e2": float(np.mean(s_io_r_int8 >= t_cnf)),
                            "iot23_fpr_1e2_boot_low": 0.0,
                            "iot23_fpr_1e2_boot_high": 0.0,
                        }
                    )
                    per_seed_ablation.append(
                        {
                            "seed": sd,
                            "checkpoint_k": k,
                            "ablation": "ablation_no_evt_3sigma",
                            "auroc": base_a["auroc"],
                            "auprc": base_a["auprc"],
                            "tau_evt_1e3": tau_3s,
                            "tau_evt_1e2": tau_3s,
                            "tpr_evt_1e3": float(np.mean(atk_te_scores >= tau_3s)),
                            "fpr_evt_1e3": float(np.mean(fp_3s)),
                            "fpr_1e3_boot_low": 0.0,
                            "fpr_1e3_boot_high": 0.0,
                            "tpr_evt_1e2": float(np.mean(atk_te_scores >= tau_3s)),
                            "fpr_evt_1e2": float(np.mean(fp_3s)),
                            "fpr_1e2_boot_low": 0.0,
                            "fpr_1e2_boot_high": 0.0,
                            "oracle_tpr_at_fpr_1e2": base_a["oracle_tpr_at_fpr_1e2"],
                            "iot23_fpr_evt_1e2": float(np.mean(s_io_r_int8 >= tau_3s)),
                            "iot23_fpr_1e2_boot_low": 0.0,
                            "iot23_fpr_1e2_boot_high": 0.0,
                        }
                    )

        print(f"[+] Completed checkpoint k={k} across seeds {SEEDS} & baselines.", flush=True)

    # RQ2: Progressive [4, 8, 16] vs Single Checkpoint Delay & Leakage across seeds 42..46
    ttv_by_k = {k: compute_time_to_verdict_ms(df_test, early_n=k) / 1000.0 for k in CHECKPOINTS}
    raw_vlens = df_test["raw_valid_len"].to_numpy(dtype=int)
    tot_pay_pkts = df_test["total_payload_pkts"].to_numpy(dtype=int) if "total_payload_pkts" in df_test.columns else raw_vlens

    for sd in SEEDS:
        scores_sd = {}
        cals_sd = {}
        for k in CHECKPOINTS:
            int8_p = os.path.join(work_models_dir, f"ae_k{k}_s{sd}_int8.onnx")
            X_ca_k, _, _ = extract_matrix_from_df(df_calib, early_n=k)
            cals_sd[k] = score_onnx_model(int8_p, X_ca_k[df_calib["raw_valid_len"].to_numpy(dtype=int) >= k])
            X_te_k, _, _ = extract_matrix_from_df(df_test, early_n=k)
            scores_sd[k] = score_onnx_model(int8_p, X_te_k)

        scheme_defs = [
            ("single_k4", [(4, 0.01)]),
            ("single_k8", [(8, 0.01)]),
            ("single_k16", [(16, 0.01)]),
            ("progressive_4_8_16_equal", [(4, 0.01 / 3.0), (8, 0.01 / 3.0), (16, 0.01 / 3.0)]),
            ("progressive_4_8_16_front_loaded", [(4, 0.005), (8, 0.003), (16, 0.002)]),
        ]
        for s_name, ckpt_alphas in scheme_defs:
            taus = {ck: float(fit_evt_threshold(cals_sd[ck], alpha)["threshold"]) for ck, alpha in ckpt_alphas}
            dropped = np.zeros(len(df_test), dtype=int)
            vpkt = np.zeros(len(df_test), dtype=int)
            vtime_s = np.zeros(len(df_test), dtype=np.float64)
            leaked = np.zeros(len(df_test), dtype=int)

            last_ck = ckpt_alphas[-1][0]
            for i in range(len(df_test)):
                vl = int(raw_vlens[i])
                tp_tot = max(vl, int(tot_pay_pkts[i]))
                hit = False
                for ck, _a in ckpt_alphas:
                    if vl >= ck and float(scores_sd[ck][i]) >= taus[ck]:
                        dropped[i] = 1
                        vpkt[i] = ck
                        vtime_s[i] = float(ttv_by_k[ck][i])
                        leaked[i] = ck
                        hit = True
                        break
                if not hit:
                    vpkt[i] = min(vl, last_ck)
                    rk = max([ck for ck, _a in ckpt_alphas if vl >= ck], default=ckpt_alphas[0][0])
                    vtime_s[i] = float(ttv_by_k[rk][i])
                    leaked[i] = tp_tot

            for slice_label, mask_arr in [("overall", np.ones(len(df_test), dtype=bool))] + [
                (f"cell_{cell}", (df_test["session_id"].astype(str) == cell).to_numpy()) for cell in sorted(df_test["session_id"].unique())
            ]:
                atk_m = mask_arr & (y_test_all == 1)
                ben_m = mask_arr & (y_test_all == 0)
                det_atk_m = atk_m & (dropped == 1)
                per_seed_prog_delay.append(
                    {
                        "seed": sd,
                        "slice": slice_label,
                        "scheme": s_name,
                        "target_fpr": 0.01,
                        "achieved_benign_fpr": float(np.mean(dropped[ben_m])) if np.any(ben_m) else 0.0,
                        "tpr": float(np.mean(dropped[atk_m])) if np.any(atk_m) else 0.0,
                        "mean_c2_verdict_pkt_detected": float(np.mean(vpkt[det_atk_m])) if np.any(det_atk_m) else 0.0,
                        "mean_c2_packets_leaked": float(np.mean(leaked[atk_m])) if np.any(atk_m) else 0.0,
                        "mean_c2_ttv_s_detected": float(np.mean(vtime_s[det_atk_m])) if np.any(det_atk_m) else 0.0,
                        "p50_c2_ttv_s_detected": float(np.median(vtime_s[det_atk_m])) if np.any(det_atk_m) else 0.0,
                        "p95_c2_ttv_s_detected": float(np.percentile(vtime_s[det_atk_m], 95)) if np.any(det_atk_m) else 0.0,
                    }
                )

    # Aggregate results_main.csv across seeds
    raw_main_df = pd.DataFrame(per_seed_main)
    agg_main_rows = []
    for (model, ck, subset), grp in raw_main_df.groupby(["model", "checkpoint_k", "subset"], sort=False):
        agg_main_rows.append(
            {
                "evidence_type": "REAL PUBLIC DATA",
                "dataset": "TQH-C2_Testbed_D_pcap + IoT-23_benign",
                "model": model,
                "checkpoint_k": int(ck),
                "subset": subset,
                "n_seeds": int(len(grp)),
                "auroc_mean": round(float(grp["auroc"].mean()), 4),
                "auroc_std": round(float(grp["auroc"].std(ddof=0)), 4),
                "auprc_mean": round(float(grp["auprc"].mean()), 4),
                "auprc_std": round(float(grp["auprc"].std(ddof=0)), 4),
                "tpr_at_1e3_mean": round(float(grp["tpr_evt_1e3"].mean()), 4),
                "tpr_at_1e3_std": round(float(grp["tpr_evt_1e3"].std(ddof=0)), 4),
                "achieved_fpr_at_1e3_mean": round(float(grp["fpr_evt_1e3"].mean()), 5),
                "fpr_1e3_capture_boot_ci95": f"[{grp['fpr_1e3_boot_low'].mean():.5f}, {grp['fpr_1e3_boot_high'].mean():.5f}]",
                "tpr_at_1e2_mean": round(float(grp["tpr_evt_1e2"].mean()), 4),
                "tpr_at_1e2_std": round(float(grp["tpr_evt_1e2"].std(ddof=0)), 4),
                "achieved_fpr_at_1e2_mean": round(float(grp["fpr_evt_1e2"].mean()), 5),
                "fpr_1e2_capture_boot_ci95": f"[{grp['fpr_1e2_boot_low'].mean():.5f}, {grp['fpr_1e2_boot_high'].mean():.5f}]",
                "oracle_tpr_at_exact_fpr_1e2_mean": round(float(grp["oracle_tpr_at_fpr_1e2"].mean()), 4),
                "iot23_zero_shot_fpr_1e2_mean": round(float(grp["iot23_fpr_evt_1e2"].mean()), 4),
                "iot23_fpr_1e2_capture_boot_ci95": f"[{grp['iot23_fpr_1e2_boot_low'].mean():.4f}, {grp['iot23_fpr_1e2_boot_high'].mean():.4f}]",
            }
        )
    main_summary_df = pd.DataFrame(agg_main_rows)
    main_summary_df.to_csv(os.path.join(ev_dir, "results_main.csv"), index=False)

    # Aggregate results_ablation.csv
    raw_abl_df = pd.DataFrame(per_seed_ablation)
    agg_abl_rows = []
    for (abl, ck), grp in raw_abl_df.groupby(["ablation", "checkpoint_k"], sort=False):
        agg_abl_rows.append(
            {
                "evidence_type": "REAL PUBLIC DATA",
                "ablation": abl,
                "checkpoint_k": int(ck),
                "n_seeds": int(len(grp)),
                "auroc_mean": round(float(grp["auroc"].mean()), 4),
                "auroc_std": round(float(grp["auroc"].std(ddof=0)), 4),
                "auprc_mean": round(float(grp["auprc"].mean()), 4),
                "tpr_at_1e2_mean": round(float(grp["tpr_evt_1e2"].mean()), 4),
                "achieved_fpr_at_1e2_mean": round(float(grp["fpr_evt_1e2"].mean()), 5),
                "iot23_zero_shot_fpr_1e2_mean": round(float(grp["iot23_fpr_evt_1e2"].mean()), 4),
            }
        )
    abl_summary_df = pd.DataFrame(agg_abl_rows)
    abl_summary_df.to_csv(os.path.join(ev_dir, "results_ablation.csv"), index=False)

    # Aggregate results_threshold_calibration.csv
    raw_cal_df = pd.DataFrame(per_seed_calib)
    agg_cal_rows = []
    for (ck, alpha), grp in raw_cal_df.groupby(["checkpoint_k", "target_fpr"], sort=True):
        agg_cal_rows.append(
            {
                "evidence_type": "REAL PUBLIC DATA",
                "checkpoint_k": int(ck),
                "target_fpr": float(alpha),
                "n_calib": int(grp["n_calib"].iloc[0]),
                "n_test_benign": int(grp["n_test_benign"].iloc[0]),
                "conformal_valid_regime": bool(grp["conformal_valid_regime"].iloc[0]),
                "conformal_min_alpha": round(float(grp["conformal_min_alpha"].iloc[0]), 6),
                "tqh_evt_fpr_mean": round(float(grp["tqh_evt_fpr"].mean()), 5),
                "tqh_evt_tpr_mean": round(float(grp["tqh_evt_tpr"].mean()), 4),
                "tqh_evt_boot_ci95": f"[{grp['tqh_evt_boot_low'].mean():.5f}, {grp['tqh_evt_boot_high'].mean():.5f}]",
                "tqh_evt_cp_ci95": f"[{grp['tqh_evt_cp_low'].mean():.5f}, {grp['tqh_evt_cp_high'].mean():.5f}]",
                "tqh_conformal_fpr_mean": round(float(grp["tqh_conformal_fpr"].mean()), 5),
                "tqh_conformal_tpr_mean": round(float(grp["tqh_conformal_tpr"].mean()), 4),
                "tqh_conformal_boot_ci95": f"[{grp['tqh_conformal_boot_low'].mean():.5f}, {grp['tqh_conformal_boot_high'].mean():.5f}]",
                "tqh_3sigma_fpr_mean": round(float(grp["tqh_3sigma_fpr"].mean()), 5),
                "tqh_3sigma_tpr_mean": round(float(grp["tqh_3sigma_tpr"].mean()), 4),
                "iot23_evt_fpr_mean": round(float(grp["iot23_evt_fpr"].mean()), 4),
                "iot23_conformal_fpr_mean": round(float(grp["iot23_conformal_fpr"].mean()), 4),
            }
        )
    cal_summary_df = pd.DataFrame(agg_cal_rows)
    cal_summary_df.to_csv(os.path.join(ev_dir, "results_threshold_calibration.csv"), index=False)

    # Aggregate results_delay.csv (+ add SlowC2TrackerAlone delay row)
    raw_del_df = pd.DataFrame(per_seed_prog_delay)
    agg_del_rows = []
    k16_base_leaked = float(
        raw_del_df[(raw_del_df["slice"] == "overall") & (raw_del_df["scheme"] == "single_k16")]["mean_c2_packets_leaked"].mean()
    )
    for (sl, sch), grp in raw_del_df.groupby(["slice", "scheme"], sort=False):
        mlk = float(grp["mean_c2_packets_leaked"].mean())
        agg_del_rows.append(
            {
                "evidence_type": "REAL PUBLIC DATA",
                "slice": sl,
                "scheme": sch,
                "target_fpr": 0.01,
                "achieved_benign_fpr_mean": round(float(grp["achieved_benign_fpr"].mean()), 5),
                "tpr_mean": round(float(grp["tpr"].mean()), 4),
                "tpr_std": round(float(grp["tpr"].std(ddof=0)), 4),
                "mean_c2_verdict_pkt_detected": round(float(grp["mean_c2_verdict_pkt_detected"].mean()), 2),
                "mean_c2_packets_leaked": round(mlk, 2),
                "packets_saved_vs_single_k16": round(k16_base_leaked - mlk, 2) if sl == "overall" else 0.0,
                "mean_c2_ttv_s_detected": round(float(grp["mean_c2_ttv_s_detected"].mean()), 3),
                "p50_c2_ttv_s_detected": round(float(grp["p50_c2_ttv_s_detected"].mean()), 3),
                "p95_c2_ttv_s_detected": round(float(grp["p95_c2_ttv_s_detected"].mean()), 3),
            }
        )
    atk_trk_det = (y_test_all == 1) & (tracker_flags_test == 1)
    agg_del_rows.append(
        {
            "evidence_type": "REAL PUBLIC DATA",
            "slice": "overall",
            "scheme": "SlowC2TrackerAlone_8conns",
            "target_fpr": 0.01,
            "achieved_benign_fpr_mean": round(float(np.mean(tracker_flags_test[y_test_all == 0])), 5),
            "tpr_mean": round(float(np.mean(tracker_flags_test[y_test_all == 1])), 4),
            "tpr_std": 0.0,
            "mean_c2_verdict_pkt_detected": 0.0,
            "mean_c2_packets_leaked": round(float(np.mean(tot_pay_pkts[y_test_all == 1])), 2),
            "packets_saved_vs_single_k16": 0.0,
            "mean_c2_ttv_s_detected": round(float(np.mean(tracker_delays_s[atk_trk_det])), 2) if np.any(atk_trk_det) else 0.0,
            "p50_c2_ttv_s_detected": round(float(np.median(tracker_delays_s[atk_trk_det])), 2) if np.any(atk_trk_det) else 0.0,
            "p95_c2_ttv_s_detected": round(float(np.percentile(tracker_delays_s[atk_trk_det], 95)), 2) if np.any(atk_trk_det) else 0.0,
        }
    )
    del_summary_df = pd.DataFrame(agg_del_rows)
    del_summary_df.to_csv(os.path.join(ev_dir, "results_delay.csv"), index=False)

    # RQ4b: Real-feature drift & poisoning replay
    assert seed42_cal_scores_k16 is not None and seed42_val_scores_k16 is not None and seed42_iot_scores_k16 is not None
    drift_df, drift_traces = run_real_drift_replay(
        seed42_cal_scores_k16,
        df_val,
        seed42_val_scores_k16,
        df_iot23,
        seed42_iot_scores_k16,
        seed42_tau_k16_1e2,
    )
    drift_df.to_csv(os.path.join(ev_dir, "results_drift_replay.csv"), index=False)

    # Diagnostics & per-cell breakdown (§4.6 — computed without any test tuning!)
    cell_rows = []
    s16_all = seed42_scores_all[16]
    for cell in sorted(df_test["session_id"].unique()):
        cm = (df_test["session_id"].astype(str) == cell).to_numpy()
        yc = y_test_all[cm]
        sc = s16_all[cm]
        iv = int(df_test.loc[cm, "interval_s"].iloc[0])
        jt = int(df_test.loc[cm, "jitter_pct"].iloc[0])
        cell_rows.append(
            {
                "capture_cell": cell,
                "interval_s": iv,
                "jitter_pct": jt,
                "n_benign": int((yc == 0).sum()),
                "n_c2": int((yc == 1).sum()),
                "ae_k16_auroc": round(float(roc_auc_score(yc, sc)), 4) if len(np.unique(yc)) > 1 else 0.5,
                "ae_k16_tpr_1e2": round(float(np.mean(sc[yc == 1] >= seed42_tau_k16_1e2)), 4),
                "ae_k16_benign_fpr_1e2": round(float(np.mean(sc[yc == 0] >= seed42_tau_k16_1e2)), 4),
                "tracker_tpr": round(float(np.mean(tracker_flags_test[cm][yc == 1])), 4),
                "tracker_benign_fpr": round(float(np.mean(tracker_flags_test[cm][yc == 0])), 4),
            }
        )
    cell_df = pd.DataFrame(cell_rows).sort_values(["interval_s", "jitter_pct"]).reset_index(drop=True)
    cell_df.to_csv(os.path.join(ev_dir, "results_per_cell_breakdown.csv"), index=False)

    # Validation-set permutation importance on k=16 INT8 model (identifies which features separate Merlin C2 vs benign)
    X_val16, y_val16, fcols16 = extract_matrix_from_df(df_val, early_n=16)
    p16_s42 = os.path.join(art_dir, "ae_ckpt_k16_int8.onnx")
    base_val_auroc = float(roc_auc_score(y_val16, score_onnx_model(p16_s42, X_val16))) if len(np.unique(y_val16)) > 1 else 0.5
    perm_imp: List[Dict[str, Any]] = []
    rng_p = np.random.default_rng(42)
    for f_idx, fname in enumerate(fcols16):
        drops = []
        for _ in range(3):
            Xp = X_val16.copy()
            Xp[:, f_idx] = rng_p.permutation(Xp[:, f_idx])
            drops.append(base_val_auroc - float(roc_auc_score(y_val16, score_onnx_model(p16_s42, Xp))))
        perm_imp.append({"feature": fname, "auroc_drop_val": round(float(np.mean(drops)), 5)})
    perm_imp.sort(key=lambda d: abs(float(d["auroc_drop_val"])), reverse=True)

    diag_payload = {
        "evidence_type": "REAL PUBLIC DATA (pre-planned diagnostics, zero test tuning)",
        "validation_k16_base_auroc": round(base_val_auroc, 4),
        "top_10_validation_permutation_features": perm_imp[:10],
        "score_quantiles_k16_seed42": {
            "calib_benign_p50_p90_p99": [round(float(x), 6) for x in np.percentile(seed42_cal_scores_k16, [50, 90, 99])],
            "test_benign_p50_p90_p99": [round(float(x), 6) for x in np.percentile(s16_all[y_test_all == 0], [50, 90, 99])],
            "test_c2_p50_p90_p99": [round(float(x), 6) for x in np.percentile(s16_all[y_test_all == 1], [50, 90, 99])],
            "iot23_benign_p50_p90_p99": [round(float(x), 6) for x in np.percentile(seed42_iot_scores_k16, [50, 90, 99])],
        },
        "per_cell_test_breakdown": cell_rows,
    }
    with open(os.path.join(ev_dir, "diagnostics_failure_analysis.json"), "w", encoding="utf-8") as f:
        json.dump(diag_payload, f, indent=2)

    # Save exported real model card manifest in artifacts/models_v1/manifest.json
    with open(os.path.join(art_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(
            {
                "data_source": "real-public-tqh-c2-d",
                "feature_schema_version": 2,
                "early_n": 16,
                "checkpoints": list(CHECKPOINTS),
                "seed": 42,
                "epochs": args.epochs,
                "checkpoint_models": seed42_artifact_manifest,
            },
            f,
            indent=2,
        )

    render_real_figures(fig_dir, df_test, seed42_scores_all, main_summary_df, del_summary_df, cal_summary_df, drift_traces, cell_df)
    shutil.rmtree(work_models_dir, ignore_errors=True)

    elapsed = round(time.perf_counter() - t_start, 2)
    print(f"[+] Completed Phase 4 real-data offline experiments in {elapsed}s -> {ev_dir} & {fig_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
