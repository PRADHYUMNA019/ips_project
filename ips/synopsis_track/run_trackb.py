#!/usr/bin/env python3
"""ips/synopsis_track/run_trackb.py — End-to-end Track B runner (Prompt 13 B1–B5).

Runs on downloaded REAL PUBLIC DATA under $IPS_DATA_ROOT/track_b (OFFLINE / SIMULATED only):
1. Cleans & saves cached processed parquets (CIC-IDS2018 9 days, CTU-13 6 scenarios) + cleaning stats.
2. Freezes chronological 60/20/20 train/val/test parquets; reads test ONCE per dataset via test_lock.py.
3. Trains all 6 models across seeds (42, 43, 44 for stochastic; 42 for deterministic), fits fusion &
   policy thresholds on VAL ONLY, selects best model on VAL balanced accuracy (never test).
4. Evaluates on TEST once: precision, recall, F1, balanced accuracy, AUROC, AUPRC, FPR@TPR=0.90/0.95,
   model size, latency p50/p99, throughput, peak RAM (tracemalloc), CPU time (x86 Windows host).
5. Runs LOAO (leave-one-attack-class-out) across every attack family with 1,000-resample bootstrap CIs.
6. Runs chronological drift + gradual-shift evaluation (ADWIN + PageHinkley, unguarded vs guarded).
7. Runs deterministic event-driven simulator (seed 42) emitting JSONL decision & review logs.
8. Writes demo/evidence/track_b/*.{csv,json,md} and demo/figures/track_b/fig_trackb_comparison.png.
"""

from __future__ import annotations

import argparse
import json
import time
import tracemalloc
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from datasets.download_trackb import CIC_FILES, CTU_FILES, get_data_root  # noqa: E402
from ips.synopsis_track.drift import evaluate_drift_stream  # noqa: E402
from ips.synopsis_track.features import (  # noqa: E402
    CIC_SAFE_FEATURES,
    CTU13_SAFE_FEATURES,
    chronological_split_by_capture,
    fit_scaler_and_transform,
    load_cic_day_csv,
    load_ctu13_binetflow,
    select_safe_features,
)
from ips.synopsis_track.fusion import select_best_fusion  # noqa: E402
from ips.synopsis_track.models import (  # noqa: E402
    AutoencoderONNXTrackB,
    HoeffdingTreeTrackB,
    IsolationForestTrackB,
    LinearSVMTrackB,
    RandomForestTrackB,
    SmallNNONNXTrackB,
    TrackBModel,
)
from ips.synopsis_track.policy import choose_policy_thresholds_on_val  # noqa: E402
from ips.synopsis_track.simulator import run_event_driven_simulator  # noqa: E402
from ips.synopsis_track.test_lock import load_trackb_test_split  # noqa: E402

torch.set_num_threads(4)
REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "demo" / "evidence" / "track_b"
FIG_DIR = REPO_ROOT / "demo" / "figures" / "track_b"

SEEDS_STOCHASTIC = [42, 43, 44]
ASSUMED_HOST_TDP_W = 15.0  # Documented assumption for x86 laptop CPU ESTIMATE only


def _fpr_at_tpr(y_true: np.ndarray, scores: np.ndarray, target_tpr: float) -> float:
    if len(np.unique(y_true)) < 2:
        return float("nan")
    fpr, tpr, _ = roc_curve(y_true, scores)
    hits = np.where(tpr >= target_tpr)[0]
    return float(fpr[hits[0]]) if len(hits) else 1.0


def _bootstrap_recall_ci(
    hits: np.ndarray,
    groups: np.ndarray | None,
    n_boot: int = 1000,
    seed: int = 42,
) -> tuple[float, float, str]:
    rng = np.random.default_rng(seed)
    n = len(hits)
    if n == 0:
        return 0.0, 0.0, "empty"
    if groups is not None:
        uniq = np.unique(groups)
        if len(uniq) >= 3:
            g_means = np.array([hits[groups == g].mean() for g in uniq], dtype=np.float64)
            idx = rng.integers(0, len(uniq), size=(n_boot, len(uniq)))
            samples = g_means[idx].mean(axis=1)
            return float(np.quantile(samples, 0.025)), float(np.quantile(samples, 0.975)), "capture"
    idx = rng.integers(0, n, size=(n_boot, n))
    samples = hits[idx].mean(axis=1)
    return float(np.quantile(samples, 0.025)), float(np.quantile(samples, 0.975)), "flow"


def _compute_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, float]:
    preds = (scores >= threshold).astype(np.int64)
    has_both = len(np.unique(y_true)) > 1
    return {
        "precision": float(precision_score(y_true, preds, zero_division=0)),
        "recall": float(recall_score(y_true, preds, zero_division=0)),
        "f1": float(f1_score(y_true, preds, zero_division=0)),
        "balanced_acc": float(balanced_accuracy_score(y_true, preds)) if has_both else 0.0,
        "auroc": float(roc_auc_score(y_true, scores)) if has_both else 0.0,
        "auprc": float(average_precision_score(y_true, scores)) if has_both else 0.0,
        "fpr_at_tpr90": _fpr_at_tpr(y_true, scores, 0.90),
        "fpr_at_tpr95": _fpr_at_tpr(y_true, scores, 0.95),
    }


def _choose_threshold_val(y_val: np.ndarray, scores_val: np.ndarray) -> float:
    """Choose classification threshold strictly on validation split maximizing balanced accuracy."""
    best_t = 0.5
    best_ba = -1.0
    for t in np.linspace(0.05, 0.95, 37):
        preds = (scores_val >= t).astype(np.int64)
        ba = float(balanced_accuracy_score(y_val, preds)) if len(np.unique(y_val)) > 1 else 0.0
        if ba > best_ba:
            best_ba = ba
            best_t = float(t)
    return best_t


def _profile_model_inference(model: TrackBModel, X_sample: np.ndarray) -> dict[str, float]:
    """Measure batch-1 p50/p99 latency, repeated perf_counter_ns batch throughput/energy EST, and peak tracemalloc RAM."""
    n_lat = min(100, len(X_sample))
    lat_us: list[float] = []
    # Warmup
    _ = model.score_proba(X_sample[: min(10, len(X_sample))])
    for i in range(n_lat):
        row = X_sample[i : i + 1]
        t0 = time.perf_counter_ns()
        _ = model.score_proba(row)
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)

    batch = X_sample[: min(2000, len(X_sample))]
    # Measure peak Python heap allocations on one separate pass so tracemalloc overhead does not skew timing.
    tracemalloc.start()
    _ = model.score_proba(batch)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    # Repeat inference over >= 0.25 s using monotonic high-resolution perf_counter_ns (avoids coarse process_time ticks).
    target_ns = 250_000_000
    min_reps = 5
    max_reps = 2000
    reps = 0
    t_start_ns = time.perf_counter_ns()
    while reps < min_reps or ((time.perf_counter_ns() - t_start_ns) < target_ns and reps < max_reps):
        _ = model.score_proba(batch)
        reps += 1
    elapsed_ns = max(1, time.perf_counter_ns() - t_start_ns)
    total_flows = max(1, len(batch) * reps)
    wall_s_per_flow = (elapsed_ns * 1e-9) / total_flows
    est_uj_per_flow = wall_s_per_flow * ASSUMED_HOST_TDP_W * 1e6
    return {
        "latency_b1_p50_us": round(float(np.percentile(lat_us, 50)), 2),
        "latency_b1_p99_us": round(float(np.percentile(lat_us, 99)), 2),
        "throughput_flows_per_s": round(float(total_flows / (elapsed_ns * 1e-9)), 1),
        "peak_ram_kb": round(float(peak_bytes / 1024.0), 2),
        "cpu_us_per_decision": round(float(wall_s_per_flow * 1e6), 4),
        "est_energy_uj_per_decision": round(float(est_uj_per_flow), 4),
        "timing_reps": int(reps),
        "timing_elapsed_ms": round(float(elapsed_ns / 1e6), 2),
    }


def _build_models(seed: int) -> list[TrackBModel]:
    return [
        RandomForestTrackB(seed=seed, n_estimators=80, max_depth=12),
        LinearSVMTrackB(seed=seed),
        HoeffdingTreeTrackB(max_fit_rows=30_000, seed=seed),
        SmallNNONNXTrackB(seed=seed, epochs=12, batch_size=256),
        IsolationForestTrackB(seed=seed, n_estimators=100),
        AutoencoderONNXTrackB(seed=seed, epochs=12, batch_size=256),
    ]


def _prepare_dataset(
    dataset_key: str, raw_base: Path, proc_base: Path, max_per_split_class: int
) -> tuple[Path, Path, Path, tuple[str, ...], dict[str, Any]]:
    proc_base.mkdir(parents=True, exist_ok=True)
    tr_p = proc_base / f"{dataset_key}_train.parquet"
    va_p = proc_base / f"{dataset_key}_val.parquet"
    te_p = proc_base / f"{dataset_key}_test.parquet"
    clean_p = proc_base / f"{dataset_key}_cleaning.json"
    feat_names = CIC_SAFE_FEATURES if dataset_key == "cic_ids2018" else CTU13_SAFE_FEATURES

    if tr_p.exists() and va_p.exists() and te_p.exists() and clean_p.exists():
        return tr_p, va_p, te_p, feat_names, json.loads(clean_p.read_text(encoding="utf-8"))

    parts: list[pd.DataFrame] = []
    file_stats: list[dict[str, Any]] = []
    if dataset_key == "cic_ids2018":
        for fname, day in CIC_FILES:
            p = raw_base / "cic_ids2018" / fname
            if not p.exists():
                raise FileNotFoundError(f"Missing {p}; run datasets/download_trackb.py first")
            print(f"[*] Cleaning {dataset_key}/{fname} ...", flush=True)
            df_d, st = load_cic_day_csv(p, day_id=day, max_benign=max_per_split_class, max_per_family=max_per_split_class)
            if len(df_d) > 0:
                parts.append(df_d)
            file_stats.append(st)
    else:
        for item in CTU_FILES:
            p = raw_base / "ctu13" / item["filename"]
            if not p.exists():
                raise FileNotFoundError(f"Missing {p}; run datasets/download_trackb.py first")
            print(f"[*] Cleaning {dataset_key}/{item['filename']} ({item['family']}) ...", flush=True)
            df_s, st = load_ctu13_binetflow(
                p,
                scenario_id=item["scenario"],
                botnet_family=item["family"],
                max_normal=max_per_split_class,
                max_botnet=max_per_split_class,
            )
            if len(df_s) > 0:
                parts.append(df_s)
            file_stats.append(st)

    full = pd.concat(parts, ignore_index=True)
    tr_df, va_df, te_df = chronological_split_by_capture(full, 0.60, 0.20)
    tr_df.to_parquet(tr_p, index=False)
    va_df.to_parquet(va_p, index=False)
    te_df.to_parquet(te_p, index=False)

    clean_info = {
        "dataset": dataset_key,
        "total_retained": len(full),
        "train_rows": len(tr_df),
        "val_rows": len(va_df),
        "test_rows": len(te_df),
        "family_counts_total": {str(k): int(v) for k, v in full["attack_family"].value_counts().items()},
        "files": file_stats,
    }
    clean_p.write_text(json.dumps(clean_info, indent=2), encoding="utf-8")
    return tr_p, va_p, te_p, feat_names, clean_info


def _eval_dataset(dataset_key: str, raw_base: Path, proc_base: Path, max_cap: int, fast: bool) -> dict[str, Any]:
    tr_p, va_p, te_p, feat_names, clean_info = _prepare_dataset(dataset_key, raw_base, proc_base, max_cap)
    tr_df = pd.read_parquet(tr_p)
    va_df = pd.read_parquet(va_p)
    # Single auditable test-split load per Rule R5!
    te_df = load_trackb_test_split(te_p, purpose=f"trackb_final_eval_{dataset_key}")

    X_tr_raw = select_safe_features(tr_df, feat_names)
    X_va_raw = select_safe_features(va_df, feat_names)
    X_te_raw = select_safe_features(te_df, feat_names)
    _, [X_tr, X_va, X_te] = fit_scaler_and_transform(X_tr_raw, X_va_raw, X_te_raw)

    y_tr = tr_df["is_attack"].to_numpy(dtype=np.int64)
    y_va = va_df["is_attack"].to_numpy(dtype=np.int64)
    y_te = te_df["is_attack"].to_numpy(dtype=np.int64)

    seeds = [42] if fast else SEEDS_STOCHASTIC
    comp_rows: list[dict[str, Any]] = []
    val_scores_map: dict[str, np.ndarray] = {}
    test_scores_map: dict[str, np.ndarray] = {}
    best_sup_key = ""
    best_sup_va = -1.0
    best_anom_key = ""
    best_anom_va = -1.0
    prof_rows: list[dict[str, Any]] = []

    print(f"[*] Training 6 Track B models on {dataset_key} (train={len(tr_df)}, val={len(va_df)}, test={len(te_df)}) ...", flush=True)
    # Run seed 42 for all 6 models; extra seeds for stochastic models (RF, SmallNN, IF, AE)
    model_names = ["RandomForest", "LinearSVM", "HoeffdingTree", "SmallNN_INT8", "IsolationForest", "Autoencoder_INT8"]
    for m_name in model_names:
        run_seeds = [42] if m_name in {"LinearSVM", "HoeffdingTree"} else seeds
        va_preds_all: list[np.ndarray] = []
        te_preds_all: list[np.ndarray] = []
        seed_test_metrics: list[dict[str, float]] = []
        last_model: TrackBModel | None = None
        last_tau = 0.5
        last_val_ba = 0.0
        for sd in run_seeds:
            m = next(cand for cand in _build_models(sd) if cand.name == m_name)
            m.fit(X_tr, y_tr, X_va, y_va)
            p_va = m.score_proba(X_va)
            p_te = m.score_proba(X_te)
            tau_v = _choose_threshold_val(y_va, p_va)
            va_m = _compute_metrics(y_va, p_va, tau_v)
            te_m = _compute_metrics(y_te, p_te, tau_v)
            seed_test_metrics.append(te_m)
            va_preds_all.append(p_va)
            te_preds_all.append(p_te)
            last_model = m
            last_tau = tau_v
            last_val_ba = va_m["balanced_acc"]

        assert last_model is not None
        mean_va = np.mean(va_preds_all, axis=0)
        mean_te = np.mean(te_preds_all, axis=0)
        val_scores_map[m_name] = mean_va
        test_scores_map[m_name] = mean_te

        if last_model.kind == "supervised" and last_val_ba > best_sup_va:
            best_sup_va = last_val_ba
            best_sup_key = m_name
        if last_model.kind == "anomaly" and last_val_ba > best_anom_va:
            best_anom_va = last_val_ba
            best_anom_key = m_name

        prof = _profile_model_inference(last_model, X_te)
        prof_rows.append(
            {
                "dataset": dataset_key,
                "model": m_name,
                "kind": last_model.kind,
                "model_size_kb": round(last_model.model_size_bytes / 1024.0, 2),
                "param_count": last_model.param_count,
                **prof,
                "platform_label": "x86 Windows host (NOT target embedded device)",
                "energy_label": f"ESTIMATE ({ASSUMED_HOST_TDP_W:.0f}W assumed CPU TDP)",
            }
        )

        row: dict[str, Any] = {
            "dataset": dataset_key,
            "model": m_name,
            "kind": last_model.kind,
            "seeds": ",".join(str(s) for s in run_seeds),
            "val_tau": round(last_tau, 4),
            "val_balanced_acc": round(last_val_ba, 4),
            "model_size_kb": round(last_model.model_size_bytes / 1024.0, 2),
            "latency_b1_p50_us": prof["latency_b1_p50_us"],
            "peak_ram_kb": prof["peak_ram_kb"],
        }
        for k in ("precision", "recall", "f1", "balanced_acc", "auroc", "auprc", "fpr_at_tpr90", "fpr_at_tpr95"):
            vals = [sm[k] for sm in seed_test_metrics]
            row[k] = round(float(np.mean(vals)), 4)
            row[f"{k}_sd"] = round(float(np.std(vals)), 4)
        comp_rows.append(row)
        print(
            f"    {m_name:18s} val_BA={last_val_ba:.4f}  test_F1={row['f1']:.4f}  test_BA={row['balanced_acc']:.4f}  AUROC={row['auroc']:.4f}",
            flush=True,
        )

    # Calibrated Risk Fusion fitted strictly on VAL
    best_fusion, fusion_val_report = select_best_fusion(val_scores_map[best_sup_key], val_scores_map[best_anom_key], y_va)
    p_fus_va = best_fusion.fuse(val_scores_map[best_sup_key], val_scores_map[best_anom_key])
    p_fus_te = best_fusion.fuse(test_scores_map[best_sup_key], test_scores_map[best_anom_key])
    tau_fus_val = _choose_threshold_val(y_va, p_fus_va)
    fus_va_m = _compute_metrics(y_va, p_fus_va, tau_fus_val)
    fus_te_m = _compute_metrics(y_te, p_fus_te, tau_fus_val)
    comp_rows.append(
        {
            "dataset": dataset_key,
            "model": f"Fused({best_fusion.mode}:{best_sup_key}+{best_anom_key})",
            "kind": "fused",
            "seeds": ",".join(str(s) for s in seeds),
            "val_tau": round(tau_fus_val, 4),
            "val_balanced_acc": round(fus_va_m["balanced_acc"], 4),
            "model_size_kb": 0.0,
            "latency_b1_p50_us": 0.0,
            "peak_ram_kb": 0.0,
            **{
                k: round(fus_te_m[k], 4)
                for k in ("precision", "recall", "f1", "balanced_acc", "auroc", "auprc", "fpr_at_tpr90", "fpr_at_tpr95")
            },
            **{f"{k}_sd": 0.0 for k in ("precision", "recall", "f1", "balanced_acc", "auroc", "auprc", "fpr_at_tpr90", "fpr_at_tpr95")},
        }
    )

    # Event-driven decision-loop simulator (seed 42)
    pol_cfg = choose_policy_thresholds_on_val(p_fus_va, y_va, throttle_fpr_target=0.02, block_fpr_target=0.005)
    sim_res = run_event_driven_simulator(
        timestamps_s=te_df["ts_epoch"].to_numpy(dtype=np.float64),
        host_ids=te_df["src_host"].astype(str).tolist(),
        p_sup=test_scores_map[best_sup_key],
        p_anom=test_scores_map[best_anom_key],
        fused_risk=p_fus_te,
        y_true=y_te,
        policy_cfg=pol_cfg,
        decision_log_path=OUT_DIR / f"{dataset_key}_decisions_sample.jsonl",
        update_log_path=OUT_DIR / f"{dataset_key}_drift_review_log.jsonl",
        seed=42,
    )
    sim_res["dataset"] = dataset_key
    sim_res["tau_throttle"] = round(pol_cfg.tau_throttle, 4)
    sim_res["tau_block"] = round(pol_cfg.tau_block, 4)

    # LOAO — leave one attack class out (unseen attack classes, NOT true zero-days)
    families = sorted(f for f in tr_df["attack_family"].unique().tolist() if f != "Benign" and f != "OtherAttack")
    loao_rows: list[dict[str, Any]] = []
    print(f"[*] Running LOAO across {len(families)} attack families on {dataset_key}: {families}", flush=True)
    for fam in families:
        tr_keep = tr_df["attack_family"] != fam
        va_keep = va_df["attack_family"] != fam
        te_fam_mask = te_df["attack_family"] == fam
        if int(te_fam_mask.sum()) == 0:
            te_fam_mask = pd.Series(False, index=te_df.index)
        # Evaluate withheld family across held-out test rows; record explicit status if zero rows exist in test.
        eval_fam_df = te_df.loc[te_fam_mask]
        if len(eval_fam_df) == 0:
            n_tr_fam = int((tr_df["attack_family"] == fam).sum())
            n_va_fam = int((va_df["attack_family"] == fam).sum())
            loao_rows.append(
                {
                    "dataset": dataset_key,
                    "withheld_family": fam,
                    "note": f"UNABLE_TO_EVALUATE_ZERO_TEST_ROWS (train={n_tr_fam}, val={n_va_fam}, test=0)",
                    "model": "ALL",
                    "n_withheld_test": 0,
                    "recall_fpr_0p1": float("nan"),
                    "ci_lo_0p1": float("nan"),
                    "ci_hi_0p1": float("nan"),
                    "ci_unit_0p1": "none",
                    "recall_fpr_1p0": float("nan"),
                    "ci_lo_1p0": float("nan"),
                    "ci_hi_1p0": float("nan"),
                    "ci_unit_1p0": "none",
                    "recall_fpr_5p0": float("nan"),
                    "ci_lo_5p0": float("nan"),
                    "ci_hi_5p0": float("nan"),
                    "ci_unit_5p0": "none",
                }
            )
            continue
        X_tr_l, y_tr_l = X_tr_raw[tr_keep.to_numpy()], y_tr[tr_keep.to_numpy()]
        X_va_l, y_va_l = X_va_raw[va_keep.to_numpy()], y_va[va_keep.to_numpy()]
        X_fam_raw = select_safe_features(eval_fam_df, feat_names)
        _, [X_tr_s, X_va_s, X_fam_s] = fit_scaler_and_transform(X_tr_l, X_va_l, X_fam_raw)
        if len(np.unique(y_tr_l)) < 2:
            continue

        sup_l = RandomForestTrackB(seed=42, n_estimators=60, max_depth=12)
        sup_l.fit(X_tr_s, y_tr_l)
        anom_l = IsolationForestTrackB(seed=42, n_estimators=80)
        anom_l.fit(X_tr_s, y_tr_l, X_va_s, y_va_l)
        fus_l, _ = select_best_fusion(sup_l.score_proba(X_va_s), anom_l.score_proba(X_va_s), y_va_l)

        for label, va_sc, fam_sc in (
            ("RandomForest", sup_l.score_proba(X_va_s), sup_l.score_proba(X_fam_s)),
            ("IsolationForest", anom_l.score_proba(X_va_s), anom_l.score_proba(X_fam_s)),
            (
                "Fused",
                fus_l.fuse(sup_l.score_proba(X_va_s), anom_l.score_proba(X_va_s)),
                fus_l.fuse(sup_l.score_proba(X_fam_s), anom_l.score_proba(X_fam_s)),
            ),
        ):
            ben_va_sc = va_sc[y_va_l == 0]
            grps = eval_fam_df["capture_id"].to_numpy()
            rec_entry: dict[str, Any] = {
                "dataset": dataset_key,
                "withheld_family": fam,
                "note": "unseen attack class (LOAO), NOT true zero-day",
                "model": label,
                "n_withheld_test": int(len(eval_fam_df)),
            }
            for fpr_t, tag in ((0.001, "0p1"), (0.01, "1p0"), (0.05, "5p0")):
                thr = float(np.quantile(ben_va_sc, 1.0 - fpr_t))
                hits = (fam_sc >= thr).astype(np.float64)
                lo, hi, unit = _bootstrap_recall_ci(hits, grps, n_boot=1000, seed=42)
                rec_entry[f"recall_fpr_{tag}"] = round(float(hits.mean()), 4)
                rec_entry[f"ci_lo_{tag}"] = round(lo, 4)
                rec_entry[f"ci_hi_{tag}"] = round(hi, 4)
                rec_entry[f"ci_unit_{tag}"] = unit
            loao_rows.append(rec_entry)

    # Chronological drift & gradual-shift evaluation across capture windows
    ordered_caps = sorted(te_df["capture_id"].unique().tolist())
    win_scores: list[np.ndarray] = []
    win_labels: list[np.ndarray] = []
    win_ts: list[float] = []
    for cid in ordered_caps:
        sub = te_df["capture_id"].to_numpy() == cid
        sc_c = test_scores_map[best_anom_key][sub]
        lb_c = y_te[sub]
        ts_c = te_df["ts_epoch"].to_numpy(dtype=np.float64)[sub]
        step = max(50, len(sc_c) // 3)
        for s in range(0, len(sc_c), step):
            if len(sc_c[s : s + step]) >= 25:
                win_scores.append(sc_c[s : s + step])
                win_labels.append(lb_c[s : s + step])
                win_ts.append(float(ts_c[s]))

    drift_rows: list[dict[str, Any]] = []
    onset_w = max(1, len(win_scores) // 3)
    base_tau = float(np.quantile(val_scores_map[best_anom_key][y_va == 0], 0.99))
    for det_name in ("ADWIN", "PageHinkley"):
        for guarded in (False, True):
            dr = evaluate_drift_stream(
                win_scores,
                win_labels,
                win_ts,
                drift_onset_window=onset_w,
                base_threshold=base_tau,
                detector_name=det_name,
                guarded=guarded,
            )
            drift_rows.append(
                {
                    "dataset": dataset_key,
                    "detector": dr.detector,
                    "guarded_review": dr.guarded,
                    "windows": len(win_scores),
                    "drift_onset_window": dr.drift_onset_window,
                    "detection_delay_windows": dr.detection_delay_windows,
                    "detection_delay_flows": dr.detection_delay_flows,
                    "detection_delay_s": dr.detection_delay_s,
                    "false_drift_alarms": dr.false_drift_alarms,
                    "total_alarms": dr.total_alarms,
                    "accepted_updates": dr.accepted_updates,
                    "held_for_review": dr.held_for_review,
                    "recovery_time_windows": dr.recovery_time_windows,
                    "pre_drift_metric": dr.pre_drift_metric,
                    "min_post_drift_metric": dr.min_post_drift_metric,
                    "final_metric": dr.final_metric,
                }
            )

    best_row = max(comp_rows, key=lambda r: (r["val_balanced_acc"], r["f1"]))
    return {
        "dataset": dataset_key,
        "cleaning": clean_info,
        "comparison": comp_rows,
        "loao": loao_rows,
        "drift": drift_rows,
        "simulator": sim_res,
        "profiling": prof_rows,
        "fusion_val_report": fusion_val_report,
        "best_model_selected_on_val": best_row["model"],
    }


def _plot_comparison(all_comp: pd.DataFrame, out_png: Path) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    datasets = all_comp["dataset"].unique().tolist()
    fig, axes = plt.subplots(1, len(datasets), figsize=(6.8 * len(datasets), 5.0), sharey=True)
    if len(datasets) == 1:
        axes = [axes]
    palette = ["#0072B2", "#E69F00", "#009E73"]
    for ax, ds in zip(axes, datasets):
        sub = all_comp[all_comp["dataset"] == ds].copy()
        labels = [m.split("(")[0] for m in sub["model"]]
        x = np.arange(len(labels))
        w = 0.26
        ax.bar(x - w, sub["f1"], w, label="F1", color=palette[0])
        ax.bar(x, sub["balanced_acc"], w, label="Balanced Acc.", color=palette[1])
        ax.bar(x + w, sub["auroc"], w, label="AUROC", color=palette[2])
        ax.set_xticks(x)
        ax.set_xticklabels(labels, rotation=28, ha="right", fontsize=8.5)
        ax.set_ylim(0, 1.08)
        ax.set_title(f"{ds} (OFFLINE, chronological split)", fontsize=10, fontweight="bold")
        ax.grid(axis="y", alpha=0.3)
        ax.legend(fontsize=8, loc="lower left")
    fig.suptitle("Track B Synopsis-Promised Model Comparison — REAL PUBLIC DATA (OFFLINE / SIMULATED)", fontsize=11, fontweight="bold")
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def _write_markdown_summary(
    results: list[dict[str, Any]],
    comp_df: pd.DataFrame,
    loao_df: pd.DataFrame,
    drift_df: pd.DataFrame,
    prof_df: pd.DataFrame,
    sim_df: pd.DataFrame,
) -> None:
    lines = [
        "# Track B Results — Synopsis/Review-1 Complete Evaluation (`docs/RESULTS_TRACKB.md`)",
        "",
        "> **Evidence Class:** `REAL PUBLIC DATA — OFFLINE / SIMULATED` (flow-statistic datasets; frozen protocol `docs/EVAL_PROTOCOL_SYNOPSIS.md` committed in `262db61` BEFORE any model ran).",
        "> **Honesty Boundary:** Track B CSV/binetflow results are **NOT** evidence about the eBPF/XDP fast path (`docs/SCOPE_AND_TRACKS.md`). Resource figures are measured on an **x86 Windows host, NOT the target device**; energy figures are **`ESTIMATE`**.",
        "> **Terminology:** Leave-one-attack-class-out (LOAO) evaluates **unseen attack classes**, NOT true CVE zero-day exploits.",
        "",
        "## 1. Model Comparison (Selected on Validation Balanced Accuracy — Never Test)",
        "",
        "| Dataset | Model | Kind | Val BA | Test Prec | Test Rec | Test F1 | Test BA | AUROC | FPR@TPR90 | Size (KB) | Lat b1 p50 (µs) |",
        "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for _, r in comp_df.iterrows():
        lines.append(
            f"| `{r['dataset']}` | `{r['model']}` | `{r['kind']}` | {r['val_balanced_acc']:.4f} | "
            f"{r['precision']:.4f} | {r['recall']:.4f} | {r['f1']:.4f} | {r['balanced_acc']:.4f} | "
            f"{r['auroc']:.4f} | {r['fpr_at_tpr90']:.4f} | {r['model_size_kb']:.1f} | {r['latency_b1_p50_us']:.1f} |"
        )
    lines.extend(
        [
            "",
            "## 2. Leave-One-Attack-Class-Out (LOAO — Unseen Attack Classes, 1,000-Bootstrap 95% CI)",
            "",
            "| Dataset | Withheld Class | Model | n | Rec@FPR=0.1% [CI] | Rec@FPR=1% [CI] | Rec@FPR=5% [CI] |",
            "| --- | --- | --- | ---: | --- | --- | --- |",
        ]
    )
    for _, r in loao_df.iterrows():
        if pd.isna(r["recall_fpr_0p1"]):
            lines.append(
                f"| `{r['dataset']}` | `{r['withheld_family']}` | `{r['model']}` | {int(r['n_withheld_test'])} | "
                f"N/A (`{r['note']}`) | N/A | N/A |"
            )
        else:
            lines.append(
                f"| `{r['dataset']}` | `{r['withheld_family']}` | `{r['model']}` | {int(r['n_withheld_test'])} | "
                f"{r['recall_fpr_0p1']:.3f} [{r['ci_lo_0p1']:.3f},{r['ci_hi_0p1']:.3f}] | "
                f"{r['recall_fpr_1p0']:.3f} [{r['ci_lo_1p0']:.3f},{r['ci_hi_1p0']:.3f}] | "
                f"{r['recall_fpr_5p0']:.3f} [{r['ci_lo_5p0']:.3f},{r['ci_hi_5p0']:.3f}] |"
            )
    lines.extend(
        [
            "",
            "## 3. Drift Monitoring (ADWIN & Page-Hinkley, Unguarded vs. Guarded Controlled Review)",
            "",
            "| Dataset | Detector | Guarded | Delay (win / flows) | False Alarms | Accepted | Held Review | Recovery (win) | Final F1 |",
            "| --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: |",
        ]
    )
    for _, r in drift_df.iterrows():
        dw = str(r["detection_delay_windows"]) if pd.notna(r["detection_delay_windows"]) else "NONE"
        df_s = str(int(r["detection_delay_flows"])) if pd.notna(r["detection_delay_flows"]) else "NONE"
        rw = str(r["recovery_time_windows"]) if pd.notna(r["recovery_time_windows"]) else "NONE"
        lines.append(
            f"| `{r['dataset']}` | `{r['detector']}` | `{r['guarded_review']}` | {dw} / {df_s} | {r['false_drift_alarms']} | "
            f"{r['accepted_updates']} | {r['held_for_review']} | {rw} | {r['final_metric']:.4f} |"
        )
    lines.extend(
        [
            "",
            "## 4. Event-Driven Simulator (`ALLOW` / `THROTTLE` / `BLOCK`, Seed `42`)",
            "",
            "| Dataset | Flows | Prec | Rec | F1 | Bal Acc | FP-Block Rate | Allow / Throttle / Block | Rate-Limit Drops |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
        ]
    )
    for _, r in sim_df.iterrows():
        lines.append(
            f"| `{r['dataset']}` | {r['total_flows']} | {r['precision']:.4f} | {r['recall']:.4f} | {r['f1']:.4f} | "
            f"{r['balanced_accuracy']:.4f} | {r['fp_blocking_rate']:.5f} | "
            f"{r['allow_count']} / {r['throttle_count']} / {r['block_count']} | {r['throttled_rate_limit_drops']} |"
        )
    lines.extend(
        [
            "",
            "## 5. Resource Profiling (`x86 Windows host, NOT target device`; Energy = `ESTIMATE`)",
            "",
            "| Dataset | Model | Size (KB) | Params | Lat p50 / p99 (µs) | Throughput (flows/s) | Peak RAM (KB) | CPU (µs/dec) | Energy EST (µJ/dec) |",
            "| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for _, r in prof_df.iterrows():
        lines.append(
            f"| `{r['dataset']}` | `{r['model']}` | {r['model_size_kb']:.1f} | {r['param_count']} | "
            f"{r['latency_b1_p50_us']:.1f} / {r['latency_b1_p99_us']:.1f} | {r['throughput_flows_per_s']:.0f} | "
            f"{r['peak_ram_kb']:.1f} | {r['cpu_us_per_decision']:.3f} | {r['est_energy_uj_per_decision']:.2f} |"
        )
    lines.extend(["", "## 6. Dataset Cleaning & Selection Notes", ""])
    for res in results:
        ci = res["cleaning"]
        lines.append(
            f"- **`{res['dataset']}`**: total retained `{ci['total_retained']}` (`train={ci['train_rows']}`, `val={ci['val_rows']}`, `test={ci['test_rows']}`); families `{ci['family_counts_total']}`; best model selected on **val**: **`{res['best_model_selected_on_val']}`**."
        )
    lines.append("")
    lines.append("![Track B Comparison](../demo/figures/track_b/fig_trackb_comparison.png)")
    lines.append("")
    (REPO_ROOT / "docs" / "RESULTS_TRACKB.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run full Track B evaluation (CIC-IDS2018 + CTU-13)")
    parser.add_argument("--raw-dir", default=None)
    parser.add_argument("--proc-dir", default=None)
    parser.add_argument("--max-per-class", type=int, default=25_000, help="Deterministic chronological cap per class per capture")
    parser.add_argument("--fast", action="store_true", help="Single seed 42 (for quick test)")
    args = parser.parse_args()

    raw_base = Path(args.raw_dir) if args.raw_dir else get_data_root() / "track_b"
    proc_base = Path(args.proc_dir) if args.proc_dir else get_data_root() / "processed" / "track_b"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    FIG_DIR.mkdir(parents=True, exist_ok=True)

    results = []
    for ds in ("cic_ids2018", "ctu13"):
        results.append(_eval_dataset(ds, raw_base, proc_base, args.max_per_class, args.fast))

    comp_df = pd.concat([pd.DataFrame(r["comparison"]) for r in results], ignore_index=True)
    loao_df = pd.concat([pd.DataFrame(r["loao"]) for r in results], ignore_index=True)
    drift_df = pd.concat([pd.DataFrame(r["drift"]) for r in results], ignore_index=True)
    prof_df = pd.concat([pd.DataFrame(r["profiling"]) for r in results], ignore_index=True)
    sim_df = pd.DataFrame([r["simulator"] for r in results])

    comp_df.to_csv(OUT_DIR / "comparison.csv", index=False)
    loao_df.to_csv(OUT_DIR / "loao_results.csv", index=False)
    drift_df.to_csv(OUT_DIR / "drift_results.csv", index=False)
    prof_df.to_csv(OUT_DIR / "profiling.csv", index=False)
    sim_df.to_csv(OUT_DIR / "simulator_summary.csv", index=False)
    (OUT_DIR / "cleaning_summary.json").write_text(json.dumps({r["dataset"]: r["cleaning"] for r in results}, indent=2), encoding="utf-8")

    _plot_comparison(comp_df, FIG_DIR / "fig_trackb_comparison.png")
    _write_markdown_summary(results, comp_df, loao_df, drift_df, prof_df, sim_df)
    print(f"[DONE] Track B evidence written to {OUT_DIR} and docs/RESULTS_TRACKB.md", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
