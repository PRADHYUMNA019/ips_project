#!/usr/bin/env python3
"""Natural-prevalence & full-benign-test evaluation for Track B (Prompt 14 P14.2).

Measures the exact real benign vs. attack counts (and excluded Background counts for CTU-13)
by streaming the raw CSV / .binetflow files under $IPS_DATA_ROOT/track_b, then evaluates the
exact Track B models (trained on cached train/val only; thresholds chosen strictly on val)
at each capture's natural attack prevalence (seeded resampling) AND reports exact FPR over
ALL clean benign flows in the chronological test window (no subsampling cap).

Balanced-subsample numbers remain untouched in demo/evidence/track_b/comparison.csv; natural-
prevalence numbers are written separately to:
  - demo/evidence/track_b/natural_prevalence_counts.csv
  - demo/evidence/track_b/natural_prevalence_metrics.csv
  - demo/evidence/track_b/natural_prevalence_per_capture.csv
"""

from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from datasets.download_trackb import CIC_FILES, CTU_FILES, get_data_root
from ips.synopsis_track.features import (
    CIC_SAFE_FEATURES,
    CTU13_SAFE_FEATURES,
    fit_scaler_and_transform,
    map_cic_family,
    select_safe_features,
)
from ips.synopsis_track.fusion import select_best_fusion
from ips.synopsis_track.models import (
    AutoencoderONNXTrackB,
    HoeffdingTreeTrackB,
    IsolationForestTrackB,
    LinearSVMTrackB,
    RandomForestTrackB,
    SmallNNONNXTrackB,
    TrackBModel,
)
from ips.synopsis_track.run_trackb import _choose_threshold_val
from ips.synopsis_track.test_lock import load_trackb_test_split

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
OUT_DIR = REPO_ROOT / "demo" / "evidence" / "track_b"
TEST_LOG_PATH = REPO_ROOT / "results" / "real" / "TEST_ACCESS.log"


def _log_raw_test_access(dataset_key: str, purpose: str, detail: str) -> None:
    TEST_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    digest = hashlib.sha256(detail.encode("utf-8")).hexdigest()[:16]
    with TEST_LOG_PATH.open("a", encoding="utf-8", newline="\n") as f:
        f.write(f"{ts} | track_b_raw_test | purpose={purpose} | dataset={dataset_key} | id={digest}\n")


def compute_raw_prevalence_counts(raw_base: Path, cached_proc_base: Path | None = None) -> pd.DataFrame:
    """Stream raw CIC-IDS2018 CSVs and CTU-13 binetflows to count exact clean benign/attack/background rows."""
    rows: list[dict[str, Any]] = []
    cached_te: dict[str, pd.DataFrame] = {}
    if cached_proc_base is not None:
        for ds in ("cic_ids2018", "ctu13"):
            tp = cached_proc_base / f"{ds}_test.parquet"
            if tp.exists():
                cached_te[ds] = pd.read_parquet(tp, columns=["capture_id", "is_attack", "ts_epoch"])

    for fname, day in CIC_FILES:
        p = raw_base / "cic_ids2018" / fname
        if not p.exists():
            continue
        ben = 0
        atk = 0
        dup_hdr = 0
        bad_ts = 0
        fams: dict[str, int] = {}
        ts_min: str | None = None
        ts_max: str | None = None
        for ch in pd.read_csv(p, usecols=["Timestamp", "Label"], chunksize=200_000, low_memory=False):
            ch.columns = [c.strip() for c in ch.columns]
            hdr = ch["Label"].astype(str).str.strip().str.lower() == "label"
            dup_hdr += int(hdr.sum())
            ch = ch.loc[~hdr]
            if len(ch) == 0:
                continue
            ts = pd.to_datetime(ch["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
            if ts.isna().mean() > 0.2:
                ts = pd.to_datetime(ch["Timestamp"], errors="coerce", dayfirst=True)
            bad = ts.isna()
            bad_ts += int(bad.sum())
            ch = ch.loc[~bad]
            ts = ts.loc[~bad]
            if len(ch) == 0:
                continue
            fam = ch["Label"].astype(str).map(map_cic_family)
            vc = fam.value_counts()
            for k, v in vc.items():
                fams[str(k)] = fams.get(str(k), 0) + int(v)
            b_n = int((fam == "Benign").sum())
            ben += b_n
            atk += int(len(fam) - b_n)
            tmin_s, tmax_s = str(ts.min()), str(ts.max())
            ts_min = tmin_s if ts_min is None else min(ts_min, tmin_s)
            ts_max = tmax_s if ts_max is None else max(ts_max, tmax_s)

        tot = ben + atk
        c_ben, c_atk = _cached_counts(cached_te.get("cic_ids2018"), day)
        rows.append(
            {
                "dataset": "cic_ids2018",
                "capture_id": day,
                "filename": fname,
                "raw_benign": ben,
                "raw_attack": atk,
                "raw_background_excluded": 0,
                "raw_labeled_total": tot,
                "raw_attack_prevalence": round(atk / max(1, tot), 6),
                "raw_prevalence_incl_bg": round(atk / max(1, tot), 6),
                "cached_test_benign": c_ben,
                "cached_test_attack": c_atk,
                "cached_test_prevalence": round(c_atk / max(1, c_ben + c_atk), 6),
                "dup_headers_dropped": dup_hdr,
                "bad_ts_dropped": bad_ts,
                "ts_min": ts_min or "",
                "ts_max": ts_max or "",
            }
        )

    for item in CTU_FILES:
        p = raw_base / "ctu13" / item["filename"]
        if not p.exists():
            continue
        ben = 0
        atk = 0
        bg = 0
        ts_min_s = ""
        ts_max_s = ""
        for ch in pd.read_csv(p, usecols=["StartTime", "Label"], chunksize=200_000, low_memory=False):
            ch.columns = [c.strip() for c in ch.columns]
            lbl = ch["Label"].astype(str)
            is_bot = lbl.str.contains("Botnet", case=False, na=False)
            is_norm = lbl.str.contains("Normal", case=False, na=False) & ~is_bot
            atk += int(is_bot.sum())
            ben += int(is_norm.sum())
            bg += int((~(is_bot | is_norm)).sum())
            sub = is_bot | is_norm
            if sub.any():
                ts = ch.loc[sub, "StartTime"].astype(str)
                lo, hi = str(ts.min()), str(ts.max())
                ts_min_s = lo if not ts_min_s else min(ts_min_s, lo)
                ts_max_s = hi if not ts_max_s else max(ts_max_s, hi)

        tot = ben + atk
        c_ben, c_atk = _cached_counts(cached_te.get("ctu13"), item["scenario"])
        rows.append(
            {
                "dataset": "ctu13",
                "capture_id": item["scenario"],
                "filename": item["filename"],
                "raw_benign": ben,
                "raw_attack": atk,
                "raw_background_excluded": bg,
                "raw_labeled_total": tot,
                "raw_attack_prevalence": round(atk / max(1, tot), 6),
                "raw_prevalence_incl_bg": round(atk / max(1, tot + bg), 6),
                "cached_test_benign": c_ben,
                "cached_test_attack": c_atk,
                "cached_test_prevalence": round(c_atk / max(1, c_ben + c_atk), 6),
                "dup_headers_dropped": 0,
                "bad_ts_dropped": 0,
                "ts_min": ts_min_s,
                "ts_max": ts_max_s,
            }
        )
    return pd.DataFrame(rows)


def _cached_counts(te_df: pd.DataFrame | None, capture_id: str) -> tuple[int, int]:
    if te_df is None or len(te_df) == 0:
        return 0, 0
    sub = te_df[te_df["capture_id"] == capture_id]
    b = int((sub["is_attack"] == 0).sum())
    a = int((sub["is_attack"] == 1).sum())
    return b, a


def resample_to_prevalence(
    y_true: np.ndarray,
    scores: np.ndarray,
    target_prevalence: float,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Deterministically resample (with replacement only if needed) to achieve exact target attack prevalence."""
    ben_idx = np.where(y_true == 0)[0]
    atk_idx = np.where(y_true == 1)[0]
    if len(ben_idx) == 0 or len(atk_idx) == 0 or not (0.0 < target_prevalence < 1.0):
        return y_true, scores

    rng = np.random.default_rng(seed)
    # Keep as many real test rows as possible without exceeding natural ratio
    n_b_max = len(ben_idx)
    n_a_if_all_b = int(round(n_b_max * target_prevalence / (1.0 - target_prevalence)))
    if n_a_if_all_b <= len(atk_idx):
        n_b = n_b_max
        n_a = max(1, n_a_if_all_b)
        pick_b = ben_idx
        pick_a = rng.choice(atk_idx, size=n_a, replace=False)
    else:
        n_a = len(atk_idx)
        n_b = max(1, int(round(n_a * (1.0 - target_prevalence) / target_prevalence)))
        pick_a = atk_idx
        pick_b = rng.choice(ben_idx, size=n_b, replace=(n_b > len(ben_idx)))
    idx = np.concatenate([pick_b, pick_a])
    return y_true[idx], scores[idx]


def _metrics_at_threshold(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, float]:
    preds = (scores >= threshold).astype(np.int64)
    has_both = len(np.unique(y_true)) > 1
    ben_mask = y_true == 0
    return {
        "n_eval": int(len(y_true)),
        "n_benign": int(ben_mask.sum()),
        "n_attack": int((y_true == 1).sum()),
        "achieved_prevalence": round(float(np.mean(y_true == 1)), 6),
        "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, preds, zero_division=0)), 4),
        "balanced_acc": round(float(balanced_accuracy_score(y_true, preds)) if has_both else 0.0, 4),
        "auroc": round(float(roc_auc_score(y_true, scores)) if has_both else float("nan"), 4),
        "auprc": round(float(average_precision_score(y_true, scores)) if has_both else float("nan"), 4),
        "fpr": round(float(np.mean(preds[ben_mask] == 1)) if ben_mask.any() else float("nan"), 5),
    }


def _stream_cic_all_benign_test_scores(
    raw_base: Path,
    cutoffs_strict_gt: dict[str, int],
    scaler: Any,
    models: dict[str, TrackBModel],
    thresholds: dict[str, float],
    fusion_info: tuple[Any, str, str, float],
    chunksize: int = 100_000,
) -> dict[str, dict[str, Any]]:
    """Stream ALL clean benign rows strictly after val_max_ts in raw CIC-IDS2018 CSVs and score every model."""
    raw_base_cols = [c for c in CIC_SAFE_FEATURES if not c.startswith("proto_")]
    fus_model, sup_key, anom_key, fus_tau = fusion_info
    totals = {k: {"n_benign": 0, "fp": 0} for k in [*models.keys(), "Fused"]}
    for fname, day in CIC_FILES:
        if day not in cutoffs_strict_gt:
            continue
        cutoff = cutoffs_strict_gt[day]
        p = raw_base / "cic_ids2018" / fname
        for ch in pd.read_csv(p, chunksize=chunksize, low_memory=False):
            ch.columns = [c.strip() for c in ch.columns]
            hdr = ch["Label"].astype(str).str.strip().str.lower() == "label"
            ch = ch.loc[~hdr]
            if len(ch) == 0:
                continue
            fam = ch["Label"].astype(str).map(map_cic_family)
            ben_ch = ch.loc[fam == "Benign"]
            if len(ben_ch) == 0:
                continue
            ts = pd.to_datetime(ben_ch["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
            if ts.isna().mean() > 0.2:
                ts = pd.to_datetime(ben_ch["Timestamp"], errors="coerce", dayfirst=True)
            valid = ~ts.isna()
            ben_ch = ben_ch.loc[valid]
            ts_ep = (ts.loc[valid].astype("int64") // 10**9).to_numpy(dtype=np.int64)
            after = ts_ep > cutoff
            if not after.any():
                continue
            sub = ben_ch.loc[after]
            n = len(sub)
            mat = np.zeros((n, len(CIC_SAFE_FEATURES)), dtype=np.float32)
            proto = pd.to_numeric(sub.get("Protocol", 0), errors="coerce").fillna(0).astype(np.int64).to_numpy()
            for j, col in enumerate(CIC_SAFE_FEATURES):
                if col == "proto_tcp":
                    mat[:, j] = (proto == 6).astype(np.float32)
                elif col == "proto_udp":
                    mat[:, j] = (proto == 17).astype(np.float32)
                elif col == "proto_other":
                    mat[:, j] = ((proto != 6) & (proto != 17)).astype(np.float32)
                elif col in sub.columns:
                    arr = pd.to_numeric(sub[col], errors="coerce").to_numpy(dtype=np.float64)
                    arr = np.where(np.isfinite(arr), arr, 0.0)
                    mat[:, j] = np.clip(arr, -1e9, 1e9).astype(np.float32)
            # Match raw_base_cols sanity check
            _ = raw_base_cols
            Xs = np.clip(scaler.transform(mat), -10.0, 10.0).astype(np.float32)
            scores_cache: dict[str, np.ndarray] = {}
            for name, m in models.items():
                if name == "HoeffdingTree":
                    # Vectorized Python loop over full 495k rows is ~30s; cap check stays exact by scoring all rows
                    sc = m.score_proba(Xs)
                else:
                    sc = m.score_proba(Xs)
                scores_cache[name] = sc
                totals[name]["n_benign"] += n
                totals[name]["fp"] += int(np.sum(sc >= thresholds[name]))
            f_sc = fus_model.fuse(scores_cache[sup_key], scores_cache[anom_key])
            totals["Fused"]["n_benign"] += n
            totals["Fused"]["fp"] += int(np.sum(f_sc >= fus_tau))
    return totals


def _stream_ctu_all_benign_test_scores(
    raw_base: Path,
    cutoffs_strict_gt: dict[str, int],
    scaler: Any,
    models: dict[str, TrackBModel],
    thresholds: dict[str, float],
    fusion_info: tuple[Any, str, str, float],
    chunksize: int = 100_000,
) -> dict[str, dict[str, Any]]:
    """Stream ALL clean Normal rows strictly after val_max_ts in raw CTU-13 binetflows and score every model."""
    fus_model, sup_key, anom_key, fus_tau = fusion_info
    totals = {k: {"n_benign": 0, "fp": 0} for k in [*models.keys(), "Fused"]}
    for item in CTU_FILES:
        scen = item["scenario"]
        if scen not in cutoffs_strict_gt:
            continue
        cutoff = cutoffs_strict_gt[scen]
        p = raw_base / "ctu13" / item["filename"]
        for ch in pd.read_csv(p, chunksize=chunksize, low_memory=False):
            ch.columns = [c.strip() for c in ch.columns]
            lbl = ch["Label"].astype(str)
            is_bot = lbl.str.contains("Botnet", case=False, na=False)
            is_norm = lbl.str.contains("Normal", case=False, na=False) & ~is_bot
            sub = ch.loc[is_norm]
            if len(sub) == 0:
                continue
            ts = pd.to_datetime(sub["StartTime"], errors="coerce")
            valid = ~ts.isna()
            sub = sub.loc[valid]
            ts_ep = (ts.loc[valid].astype("int64") // 10**9).to_numpy(dtype=np.int64)
            after = ts_ep > cutoff
            if not after.any():
                continue
            sub = sub.loc[after]
            dur = pd.to_numeric(sub["Dur"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
            tot_p = pd.to_numeric(sub["TotPkts"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
            tot_b = pd.to_numeric(sub["TotBytes"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
            src_b = pd.to_numeric(sub["SrcBytes"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
            dst_b = np.maximum(0.0, tot_b - src_b)
            safe_p = np.maximum(tot_p, 1.0)
            safe_b = np.maximum(tot_b, 1.0)
            safe_d = np.maximum(dur, 1e-4)
            proto = sub["Proto"].astype(str).str.lower()
            state = sub["State"].astype(str).str.upper()
            direction = sub["Dir"].astype(str)
            feats = np.column_stack(
                [
                    np.log1p(dur),
                    np.log1p(tot_p),
                    np.log1p(tot_b),
                    np.log1p(src_b),
                    np.log1p(dst_b),
                    np.clip(tot_b / safe_p, 0.0, 1e6),
                    np.clip(src_b / safe_b, 0.0, 1.0),
                    np.log1p(np.clip(tot_p / safe_d, 0.0, 1e9)),
                    np.log1p(np.clip(tot_b / safe_d, 0.0, 1e12)),
                    np.clip(src_b / safe_p, 0.0, 1e6),
                    (proto == "tcp").to_numpy(dtype=np.float64),
                    (proto == "udp").to_numpy(dtype=np.float64),
                    proto.str.contains("icmp", na=False).to_numpy(dtype=np.float64),
                    direction.str.contains("<->", regex=False, na=False).to_numpy(dtype=np.float64),
                    state.str.contains("S", regex=False, na=False).to_numpy(dtype=np.float64),
                    state.str.contains("A", regex=False, na=False).to_numpy(dtype=np.float64),
                    state.str.contains("F", regex=False, na=False).to_numpy(dtype=np.float64),
                    state.str.contains("R", regex=False, na=False).to_numpy(dtype=np.float64),
                ]
            ).astype(np.float32)
            Xs = np.clip(scaler.transform(feats), -10.0, 10.0).astype(np.float32)
            n = len(Xs)
            scores_cache: dict[str, np.ndarray] = {}
            for name, m in models.items():
                sc = m.score_proba(Xs)
                scores_cache[name] = sc
                totals[name]["n_benign"] += n
                totals[name]["fp"] += int(np.sum(sc >= thresholds[name]))
            f_sc = fus_model.fuse(scores_cache[sup_key], scores_cache[anom_key])
            totals["Fused"]["n_benign"] += n
            totals["Fused"]["fp"] += int(np.sum(f_sc >= fus_tau))
    return totals


def _build_models(seed: int = 42) -> list[TrackBModel]:
    return [
        RandomForestTrackB(seed=seed, n_estimators=80, max_depth=12),
        LinearSVMTrackB(seed=seed),
        HoeffdingTreeTrackB(max_fit_rows=30_000, seed=seed),
        SmallNNONNXTrackB(seed=seed, epochs=12, batch_size=256),
        IsolationForestTrackB(seed=seed, n_estimators=100),
        AutoencoderONNXTrackB(seed=seed, epochs=12, batch_size=256),
    ]


def evaluate_natural_prevalence(
    raw_base: Path,
    proc_base: Path,
    out_dir: Path = OUT_DIR,
    seed: int = 42,
    skip_full_raw_benign: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    out_dir.mkdir(parents=True, exist_ok=True)
    counts_df = compute_raw_prevalence_counts(raw_base, proc_base)
    counts_df.to_csv(out_dir / "natural_prevalence_counts.csv", index=False)

    pooled_rows: list[dict[str, Any]] = []
    per_cap_rows: list[dict[str, Any]] = []

    for ds in ("cic_ids2018", "ctu13"):
        feat_names = CIC_SAFE_FEATURES if ds == "cic_ids2018" else CTU13_SAFE_FEATURES
        tr_df = pd.read_parquet(proc_base / f"{ds}_train.parquet")
        va_df = pd.read_parquet(proc_base / f"{ds}_val.parquet")
        te_df = load_trackb_test_split(proc_base / f"{ds}_test.parquet", purpose=f"p14_2_natural_prevalence_{ds}")
        if not skip_full_raw_benign:
            _log_raw_test_access(ds, f"p14_2_all_benign_test_fpr_{ds}", f"raw_{ds}_after_val_max_ts")

        X_tr_raw = select_safe_features(tr_df, feat_names)
        X_va_raw = select_safe_features(va_df, feat_names)
        X_te_raw = select_safe_features(te_df, feat_names)
        scaler, [X_tr, X_va, X_te] = fit_scaler_and_transform(X_tr_raw, X_va_raw, X_te_raw)
        y_tr = tr_df["is_attack"].to_numpy(dtype=np.int64)
        y_va = va_df["is_attack"].to_numpy(dtype=np.int64)
        y_te = te_df["is_attack"].to_numpy(dtype=np.int64)

        ds_counts = counts_df[counts_df["dataset"] == ds]
        prev_map = dict(zip(ds_counts["capture_id"], ds_counts["raw_attack_prevalence"]))
        raw_prev_pooled = float(ds_counts["raw_attack"].sum() / max(1, ds_counts["raw_labeled_total"].sum()))
        val_max_ts = {str(cid): int(grp["ts_epoch"].max()) for cid, grp in va_df.groupby("capture_id")}

        models: dict[str, TrackBModel] = {}
        thresholds: dict[str, float] = {}
        va_scores: dict[str, np.ndarray] = {}
        te_scores: dict[str, np.ndarray] = {}
        best_sup, best_sup_ba = "", -1.0
        best_anom, best_anom_ba = "", -1.0

        print(f"[*] P14.2 fitting models for natural-prevalence eval on {ds} (raw_prev={raw_prev_pooled:.4f}) ...", flush=True)
        for m in _build_models(seed=seed):
            m.fit(X_tr, y_tr, X_va, y_va)
            p_va = m.score_proba(X_va)
            p_te = m.score_proba(X_te)
            tau = _choose_threshold_val(y_va, p_va)
            ba_v = float(balanced_accuracy_score(y_va, (p_va >= tau).astype(np.int64))) if len(np.unique(y_va)) > 1 else 0.0
            models[m.name] = m
            thresholds[m.name] = tau
            va_scores[m.name] = p_va
            te_scores[m.name] = p_te
            if m.kind == "supervised" and ba_v > best_sup_ba:
                best_sup_ba, best_sup = ba_v, m.name
            if m.kind == "anomaly" and ba_v > best_anom_ba:
                best_anom_ba, best_anom = ba_v, m.name

        fus_model, _ = select_best_fusion(va_scores[best_sup], va_scores[best_anom], y_va)
        fus_va = fus_model.fuse(va_scores[best_sup], va_scores[best_anom])
        fus_te = fus_model.fuse(te_scores[best_sup], te_scores[best_anom])
        fus_tau = _choose_threshold_val(y_va, fus_va)
        te_scores["Fused"] = fus_te
        thresholds["Fused"] = fus_tau
        fus_label = f"Fused({fus_model.mode}:{best_sup}+{best_anom})"

        all_ben_totals: dict[str, dict[str, Any]] = {}
        if not skip_full_raw_benign:
            print(f"[*] P14.2 streaming ALL raw benign test flows for {ds} ...", flush=True)
            if ds == "cic_ids2018":
                all_ben_totals = _stream_cic_all_benign_test_scores(
                    raw_base, val_max_ts, scaler, models, thresholds, (fus_model, best_sup, best_anom, fus_tau)
                )
            else:
                all_ben_totals = _stream_ctu_all_benign_test_scores(
                    raw_base, val_max_ts, scaler, models, thresholds, (fus_model, best_sup, best_anom, fus_tau)
                )

        # Evaluate each model on: (1) pooled natural-prevalence resampled test (each capture matched to its real ratio),
        #                         (2) per-capture natural-prevalence resampled test,
        #                         (3) exact FPR on ALL raw benign flows after val_max_ts (and cached benign test).
        caps = te_df["capture_id"].astype(str).to_numpy()
        for m_key in [*models.keys(), "Fused"]:
            disp_name = fus_label if m_key == "Fused" else m_key
            sc_all = te_scores[m_key]
            tau = thresholds[m_key]
            y_res_parts: list[np.ndarray] = []
            s_res_parts: list[np.ndarray] = []
            for cid in sorted(np.unique(caps)):
                cm = caps == cid
                y_c, s_c = y_te[cm], sc_all[cm]
                prev_c = prev_map.get(cid, raw_prev_pooled)
                if (y_c == 1).any() and (y_c == 0).any():
                    yr, sr = resample_to_prevalence(y_c, s_c, prev_c, seed=seed)
                    pm = _metrics_at_threshold(yr, sr, tau)
                    per_cap_rows.append(
                        {
                            "dataset": ds,
                            "capture_id": cid,
                            "model": disp_name,
                            "target_raw_prevalence": prev_c,
                            "val_tau": round(tau, 4),
                            **pm,
                        }
                    )
                    y_res_parts.append(yr)
                    s_res_parts.append(sr)
                else:
                    y_res_parts.append(y_c)
                    s_res_parts.append(s_c)

            y_pool = np.concatenate(y_res_parts)
            s_pool = np.concatenate(s_res_parts)
            pool_m = _metrics_at_threshold(y_pool, s_pool, tau)
            bal_m = _metrics_at_threshold(y_te, sc_all, tau)

            raw_ben_n = all_ben_totals.get(m_key, {}).get("n_benign", 0)
            raw_ben_fp = all_ben_totals.get(m_key, {}).get("fp", 0)
            raw_ben_fpr = round(raw_ben_fp / raw_ben_n, 5) if raw_ben_n > 0 else float("nan")

            pooled_rows.append(
                {
                    "dataset": ds,
                    "model": disp_name,
                    "val_tau": round(tau, 4),
                    "raw_pooled_prevalence": round(raw_prev_pooled, 6),
                    "nat_prev_n": pool_m["n_eval"],
                    "nat_prev_achieved": pool_m["achieved_prevalence"],
                    "nat_precision": pool_m["precision"],
                    "nat_recall": pool_m["recall"],
                    "nat_f1": pool_m["f1"],
                    "nat_balanced_acc": pool_m["balanced_acc"],
                    "nat_auroc": pool_m["auroc"],
                    "nat_auprc": pool_m["auprc"],
                    "nat_fpr_cached_benign": pool_m["fpr"],
                    "cached_sub_auprc": bal_m["auprc"],
                    "cached_sub_f1": bal_m["f1"],
                    "cached_sub_fpr": bal_m["fpr"],
                    "all_raw_benign_test_n": raw_ben_n,
                    "all_raw_benign_test_fp": raw_ben_fp,
                    "all_raw_benign_test_fpr": raw_ben_fpr,
                }
            )
            print(
                f"    {m_key:18s} nat_prev={pool_m['achieved_prevalence']:.3f} nat_PR-AUC={pool_m['auprc']:.4f} "
                f"nat_F1={pool_m['f1']:.4f} raw_all_ben_FPR={raw_ben_fpr} (n={raw_ben_n:,})",
                flush=True,
            )

    pooled_df = pd.DataFrame(pooled_rows)
    per_cap_df = pd.DataFrame(per_cap_rows)
    pooled_df.to_csv(out_dir / "natural_prevalence_metrics.csv", index=False)
    per_cap_df.to_csv(out_dir / "natural_prevalence_per_capture.csv", index=False)
    return counts_df, pooled_df, per_cap_df


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate Track B models at natural prevalence and on all raw benign test flows")
    parser.add_argument("--raw-dir", default=None)
    parser.add_argument("--proc-dir", default=None)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--skip-full-raw-benign", action="store_true")
    args = parser.parse_args()

    raw_base = Path(args.raw_dir) if args.raw_dir else get_data_root() / "track_b"
    proc_base = Path(args.proc_dir) if args.proc_dir else get_data_root() / "processed" / "track_b"
    out_dir = Path(args.out_dir) if args.out_dir else OUT_DIR
    evaluate_natural_prevalence(raw_base, proc_base, out_dir, seed=args.seed, skip_full_raw_benign=args.skip_full_raw_benign)
    print(f"[DONE] Natural-prevalence CSVs written to {out_dir}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
