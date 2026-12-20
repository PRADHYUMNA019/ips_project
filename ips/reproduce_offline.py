#!/usr/bin/env python3
"""ips/reproduce_offline.py — Single-command Track A final offline reproduction (Prompt 13 C1).

Implements the frozen protocol in docs/EVAL_PROTOCOL_FINAL.md:
  1. 1,000-resample capture-level & flow-level bootstrap 95% CIs (seed 42) for AUROC and
     recall@FPR (0.1%, 1.0%, 5.0%) at k=4, 8, 16 and progressive [4, 8, 16].
  2. 12-capture Leave-One-Capture-Out (LOCO) CV across TQH-C2 Testbed D.
  3. INT8 (reduce_range=True and False) vs FP32 calibration (EVT, split-conformal, mean+3sigma).
  4. All 6 ablations (progressive vs single-k, masked vs unmasked, log-IAT norm, drift guard,
     INT8 vs FP32, threshold method).
  5. Windows CPU cost profiling (explicitly labelled "x86 Windows host, NOT on-device").
  6. Cross-domain zero-shot TQH-C2 D -> IoT-23 (Hue, Echo, Somfy) FPR & KS statistic.

Usage:
    python -m ips.reproduce_offline --smoke   # Fast unit/contract check on synthetic smoke fixture
    python -m ips.reproduce_offline --real    # Full reproduction on D:\\ips_data\\processed\\
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import onnxruntime as ort
import pandas as pd
import torch
from onnxruntime.quantization import QuantType, quantize_dynamic
from scipy.stats import ks_2samp
from sklearn.metrics import roc_auc_score

from ips.features import build_valid_mask_matrix, recompute_early_matrix_for_k
from ips.models.evt import compute_3sigma_threshold, compute_split_conformal_threshold, fit_evt_threshold
from ips.models.quantize import export_to_onnx, quant_pre_process
from ips.models.train import train_autoencoder
from ips.smoke.synth import generate_smoke_dataset

torch.set_num_threads(4)
REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_LOG_PATH = REPO_ROOT / "results" / "real" / "TEST_ACCESS.log"


def _train_and_export(
    X_train: np.ndarray,
    X_val: np.ndarray,
    epochs: int = 50,
    batch_size: int = 64,
    lr: float = 0.004,
    seed: int = 42,
    reduce_range: bool = True,
) -> tuple[Any, bytes, bytes, int]:
    """Train the canonical P10 EarlyFlowAutoencoder (D->32->16->8->16->32->D) and export FP32 + INT8 ONNX."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    in_dim = X_train.shape[1]
    model, _ = train_autoencoder(
        X_train,
        X_val,
        input_dim=in_dim,
        epochs=epochs,
        batch_size=batch_size,
        lr=lr,
        seed=seed,
    )
    model.eval()
    with tempfile.TemporaryDirectory(prefix="ips_c1_") as td:
        fp32_p = Path(td) / "fp32.onnx"
        i8_p = Path(td) / "int8.onnx"
        export_to_onnx(model, in_dim, str(fp32_p))
        src_for_quant = str(fp32_p)
        if quant_pre_process is not None:
            prep_p = Path(td) / "prep.onnx"
            try:
                quant_pre_process(input_model_path=str(fp32_p), output_model_path=str(prep_p), skip_symbolic_shape=True)
                if prep_p.exists():
                    src_for_quant = str(prep_p)
            except Exception:
                src_for_quant = str(fp32_p)
        quantize_dynamic(
            model_input=src_for_quant,
            model_output=str(i8_p),
            weight_type=QuantType.QInt8,
            reduce_range=reduce_range,
        )
        return model, fp32_p.read_bytes(), i8_p.read_bytes(), sum(p.numel() for p in model.parameters())


def _ort_session(onnx_bytes: bytes) -> ort.InferenceSession:
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    return ort.InferenceSession(onnx_bytes, sess_options=opts, providers=["CPUExecutionProvider"])


def _score_matrix(sess: ort.InferenceSession, X: np.ndarray, masked: bool = True) -> np.ndarray:
    Xf = X.astype(np.float32)
    recon = sess.run(None, {"input": Xf})[0].astype(np.float32)
    sq = (Xf - recon) ** 2
    if not masked:
        return np.mean(sq, axis=1).astype(np.float64)
    m = build_valid_mask_matrix(Xf, expected_early_n=(Xf.shape[1] - 8) // 3).astype(np.float32)
    return (np.sum(sq * m, axis=1) / np.maximum(1.0, np.sum(m, axis=1))).astype(np.float64)


def _boot_ci_auroc_and_recalls(
    y_true: np.ndarray,
    scores: np.ndarray,
    sessions: np.ndarray,
    thresholds: dict[str, float],
    n_boot: int = 1000,
    seed: int = 42,
) -> list[dict[str, Any]]:
    rng = np.random.default_rng(seed)
    n = len(y_true)
    uniq_s = np.unique(sessions)
    rows: list[dict[str, Any]] = []

    for level in ("flow", "capture"):
        aurocs: list[float] = []
        rec_boots: dict[str, list[float]] = {k: [] for k in thresholds}
        fpr_boots: dict[str, list[float]] = {k: [] for k in thresholds}
        for _ in range(n_boot):
            if level == "flow":
                idx = rng.integers(0, n, size=n)
            else:
                pick = rng.choice(uniq_s, size=len(uniq_s), replace=True)
                idx = np.concatenate([np.where(sessions == s)[0] for s in pick])
            yb = y_true[idx]
            sb = scores[idx]
            if len(np.unique(yb)) > 1:
                aurocs.append(float(roc_auc_score(yb, sb)))
            atk = yb == 1
            ben = yb == 0
            for tname, tau in thresholds.items():
                if atk.any():
                    rec_boots[tname].append(float(np.mean(sb[atk] >= tau)))
                if ben.any():
                    fpr_boots[tname].append(float(np.mean(sb[ben] >= tau)))
        base_auc = float(roc_auc_score(y_true, scores)) if len(np.unique(y_true)) > 1 else 0.0
        entry: dict[str, Any] = {
            "bootstrap_level": level,
            "n_boot": n_boot,
            "auroc": round(base_auc, 5),
            "auroc_ci_lo": round(float(np.quantile(aurocs, 0.025)) if aurocs else base_auc, 5),
            "auroc_ci_hi": round(float(np.quantile(aurocs, 0.975)) if aurocs else base_auc, 5),
        }
        for tname, tau in thresholds.items():
            rec_pt = float(np.mean(scores[y_true == 1] >= tau)) if (y_true == 1).any() else 0.0
            fpr_pt = float(np.mean(scores[y_true == 0] >= tau)) if (y_true == 0).any() else 0.0
            rb = rec_boots[tname]
            fb = fpr_boots[tname]
            entry[f"recall_{tname}"] = round(rec_pt, 5)
            entry[f"recall_{tname}_ci_lo"] = round(float(np.quantile(rb, 0.025)) if rb else rec_pt, 5)
            entry[f"recall_{tname}_ci_hi"] = round(float(np.quantile(rb, 0.975)) if rb else rec_pt, 5)
            entry[f"fpr_{tname}"] = round(fpr_pt, 5)
            entry[f"fpr_{tname}_ci_lo"] = round(float(np.quantile(fb, 0.025)) if fb else fpr_pt, 5)
            entry[f"fpr_{tname}_ci_hi"] = round(float(np.quantile(fb, 0.975)) if fb else fpr_pt, 5)
        rows.append(entry)
    return rows


def _log_test_access(path: Path, purpose: str) -> None:
    if not path.exists():
        return
    h = hashlib.sha256()
    with path.open("rb") as f:
        for ch in iter(lambda: f.read(1024 * 1024), b""):
            h.update(ch)
    TEST_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with TEST_LOG_PATH.open("a", encoding="utf-8", newline="\n") as f:
        f.write(f"{ts} | track_a_c1 | purpose={purpose} | file={path.name} | sha256={h.hexdigest()}\n")


def _get_threshold(calib_scores: np.ndarray, method: str, alpha: float) -> float:
    if method == "EVT":
        res = fit_evt_threshold(calib_scores, target_fpr=alpha)
        return float(res["threshold"]) if isinstance(res, dict) else float(res)
    if method == "SplitConformal":
        return float(compute_split_conformal_threshold(calib_scores, target_fpr=alpha)["threshold"])
    return float(compute_3sigma_threshold(calib_scores))


def _unnorm_iat_matrix(df: pd.DataFrame, k: int) -> np.ndarray:
    X = recompute_early_matrix_for_k(df, k).copy()
    # Undo /7.0 scaling on log_iat slots [2k : 3k-1] for ablation only
    X[:, 2 * k : 3 * k - 1] = X[:, 2 * k : 3 * k - 1] * 7.0
    return X


def run_reproduction(smoke: bool, data_dir: Path, out_dir: Path, n_boot: int = 1000) -> dict[str, Any]:
    t_start = time.perf_counter()
    out_dir.mkdir(parents=True, exist_ok=True)

    if smoke:
        # Fast synthetic smoke fixture (NOT a result)
        with tempfile.TemporaryDirectory(prefix="ips_c1_smoke_") as td:
            tr_df = generate_smoke_dataset(
                n_benign=160, n_attack=0, early_n=16, session_id="smoke_tr", out_csv=os.path.join(td, "tr.csv"), seed=42
            )
            cal_df = generate_smoke_dataset(
                n_benign=160, n_attack=0, early_n=16, session_id="smoke_cal", out_csv=os.path.join(td, "cal.csv"), seed=43
            )
            val_df = generate_smoke_dataset(
                n_benign=80, n_attack=0, early_n=16, session_id="smoke_val", out_csv=os.path.join(td, "val.csv"), seed=44
            )
            te_df = generate_smoke_dataset(
                n_benign=130, n_attack=70, early_n=16, session_id="smoke_te", out_csv=os.path.join(td, "te.csv"), seed=45
            )
            all_df = pd.concat([tr_df, cal_df, te_df], ignore_index=True)
            iot_df = generate_smoke_dataset(
                n_benign=80, n_attack=0, early_n=16, session_id="smoke_iot", out_csv=os.path.join(td, "iot.csv"), seed=46
            )
            epochs = 12
    else:
        tr_df = pd.read_parquet(data_dir / "tqh_c2_d_train.parquet")
        cal_df = pd.read_parquet(data_dir / "tqh_c2_d_calib.parquet")
        val_df = pd.read_parquet(data_dir / "tqh_c2_d_val.parquet")
        val_df = val_df[val_df["is_attack"] == 0].reset_index(drop=True)
        te_path = data_dir / "tqh_c2_d_test.parquet"
        _log_test_access(te_path, "p14_1_reproduce_offline_fixed")
        te_df = pd.read_parquet(te_path)
        all_df = pd.read_parquet(data_dir / "tqh_c2_d_flows.parquet")
        iot_path = data_dir / "iot23_benign_flows.parquet"
        _log_test_access(iot_path, "p14_1_cross_domain_iot23_fixed")
        iot_df = pd.read_parquet(iot_path)
        epochs = 50

    # Ensure raw_valid_len exists for reach_k filtering
    for d in (tr_df, cal_df, val_df, te_df, all_df, iot_df):
        if "raw_valid_len" not in d.columns:
            d["raw_valid_len"] = 16
        if "session_id" not in d.columns:
            d["session_id"] = "smoke_s0"

    boot_rows: list[dict[str, Any]] = []
    quant_rows: list[dict[str, Any]] = []
    ablation_rows: list[dict[str, Any]] = []
    cross_rows: list[dict[str, Any]] = []
    cost_info: dict[str, Any] = {
        "platform_label": "x86 Windows host (NOT on-device / NOT target embedded hardware)",
        "source": "synthetic-smoke" if smoke else "real-offline",
        "checkpoints": {},
    }

    ckpt_models: dict[int, tuple[ort.InferenceSession, np.ndarray, float]] = {}
    for k in (4, 8, 16):
        tr_k = tr_df[tr_df["raw_valid_len"] >= k] if (tr_df["raw_valid_len"] >= k).sum() >= 20 else tr_df
        cal_k = cal_df[cal_df["raw_valid_len"] >= k] if (cal_df["raw_valid_len"] >= k).sum() >= 20 else cal_df
        va_k = val_df[val_df["raw_valid_len"] >= k] if (val_df["raw_valid_len"] >= k).sum() >= 20 else val_df
        te_k = te_df[te_df["raw_valid_len"] >= k] if (te_df["raw_valid_len"] >= k).sum() >= 20 else te_df

        X_tr = recompute_early_matrix_for_k(tr_k, k)
        X_cal = recompute_early_matrix_for_k(cal_k, k)
        X_va = recompute_early_matrix_for_k(va_k, k)
        X_te = recompute_early_matrix_for_k(te_k, k)
        y_te = te_k["is_attack"].to_numpy(dtype=np.int64)
        s_te = te_k["session_id"].astype(str).to_numpy()

        _, fp32_b, i8_rr_b, n_params = _train_and_export(X_tr, X_va, epochs=epochs, seed=42, reduce_range=True)
        _, _, i8_norr_b, _ = _train_and_export(X_tr, X_va, epochs=epochs, seed=42, reduce_range=False)

        sess_fp32 = _ort_session(fp32_b)
        sess_rr = _ort_session(i8_rr_b)
        sess_norr = _ort_session(i8_norr_b)

        sc_cal_rr = _score_matrix(sess_rr, X_cal, masked=True)
        sc_te_rr = _score_matrix(sess_rr, X_te, masked=True)
        ckpt_models[k] = (sess_rr, sc_cal_rr, _get_threshold(sc_cal_rr, "EVT", 0.01 / 3.0))

        # 1. Bootstrap CIs (capture & flow level)
        thrs = {
            "0p1": _get_threshold(sc_cal_rr, "EVT", 0.001),
            "1p0": _get_threshold(sc_cal_rr, "EVT", 0.01),
            "5p0": _get_threshold(sc_cal_rr, "EVT", 0.05),
        }
        for row in _boot_ci_auroc_and_recalls(y_te, sc_te_rr, s_te, thrs, n_boot=n_boot, seed=42):
            row["checkpoint"] = f"k={k}"
            row["source"] = "synthetic-smoke" if smoke else "real-offline"
            boot_rows.append(row)

        # 2. Quantization (FP32 vs INT8 reduce_range=True/False) & Threshold Calibration
        for qname, sess, qbytes in (
            ("FP32", sess_fp32, fp32_b),
            ("INT8_rr_True", sess_rr, i8_rr_b),
            ("INT8_rr_False", sess_norr, i8_norr_b),
        ):
            sc_c = _score_matrix(sess, X_cal, masked=True)
            sc_t = _score_matrix(sess, X_te, masked=True)
            auc = float(roc_auc_score(y_te, sc_t)) if len(np.unique(y_te)) > 1 else 0.0
            for method in ("EVT", "SplitConformal", "Mean3Sigma"):
                for alpha in (0.001, 0.01, 0.05):
                    tau = _get_threshold(sc_c, method, alpha)
                    ach_fpr = float(np.mean(sc_t[y_te == 0] >= tau)) if (y_te == 0).any() else 0.0
                    ach_tpr = float(np.mean(sc_t[y_te == 1] >= tau)) if (y_te == 1).any() else 0.0
                    quant_rows.append(
                        {
                            "checkpoint": f"k={k}",
                            "quant": qname,
                            "size_kb": round(len(qbytes) / 1024.0, 2),
                            "method": method,
                            "nominal_alpha": alpha,
                            "achieved_fpr": round(ach_fpr, 5),
                            "achieved_tpr": round(ach_tpr, 5),
                            "auroc": round(auc, 5),
                        }
                    )

        # 3. Windows CPU cost benchmark (batch 1)
        lats = []
        _ = _score_matrix(sess_rr, X_te[: min(10, len(X_te))])
        for i in range(min(200, len(X_te))):
            t0 = time.perf_counter_ns()
            _ = _score_matrix(sess_rr, X_te[i : i + 1])
            lats.append((time.perf_counter_ns() - t0) / 1000.0)
        t_b0 = time.perf_counter()
        _ = _score_matrix(sess_rr, X_te)
        tput = len(X_te) / max(1e-6, time.perf_counter() - t_b0)
        cost_info["checkpoints"][f"k={k}"] = {
            "params": int(n_params),
            "int8_rr_kb": round(len(i8_rr_b) / 1024.0, 2),
            "fp32_kb": round(len(fp32_b) / 1024.0, 2),
            "batch1_p50_us": round(float(np.percentile(lats, 50)), 2),
            "batch1_p99_us": round(float(np.percentile(lats, 99)), 2),
            "batch_throughput_flows_per_s": round(float(tput), 1),
        }

        # 4. Cross-domain zero-shot TQH-C2 -> IoT-23
        tau_01 = thrs["1p0"]
        tqh_ben_sc = sc_te_rr[y_te == 0]
        iot_sub = iot_df[iot_df["raw_valid_len"] >= k]
        for cap_label, sub in [("Combined", iot_sub)] + [
            (str(s), iot_sub[iot_sub["session_id"] == s]) for s in sorted(iot_sub["session_id"].unique())
        ]:
            if len(sub) == 0:
                continue
            X_iot = recompute_early_matrix_for_k(sub, k)
            sc_iot = _score_matrix(sess_rr, X_iot, masked=True)
            ks_stat = float(ks_2samp(tqh_ben_sc, sc_iot).statistic) if len(tqh_ben_sc) > 0 else 0.0
            cross_rows.append(
                {
                    "checkpoint": f"k={k}",
                    "target_capture": cap_label,
                    "n_flows": int(len(sub)),
                    "zero_shot_fpr_alpha_0p01": round(float(np.mean(sc_iot >= tau_01)), 5),
                    "ks_stat_vs_tqh_benign": round(ks_stat, 4),
                    "median_score": round(float(np.median(sc_iot)), 5),
                }
            )

        # Ablations per checkpoint
        if k == 16:
            X_te_all16 = recompute_early_matrix_for_k(te_df, 16)
            y_all = te_df["is_attack"].to_numpy(dtype=np.int64)
            sc_m = _score_matrix(sess_rr, X_te_all16, masked=True)
            sc_u = _score_matrix(sess_rr, X_te_all16, masked=False)
            ablation_rows.append(
                {
                    "ablation": "masking",
                    "variant": "masked_MSE_all_flows_k16",
                    "auroc": round(float(roc_auc_score(y_all, sc_m)), 5),
                    "fpr_at_alpha_0p01": round(float(np.mean(sc_m[y_all == 0] >= thrs["1p0"])), 5),
                }
            )
            ablation_rows.append(
                {
                    "ablation": "masking",
                    "variant": "unmasked_MSE_all_flows_k16",
                    "auroc": round(float(roc_auc_score(y_all, sc_u)), 5),
                    "fpr_at_alpha_0p01": round(float(np.mean(sc_u[y_all == 0] >= thrs["1p0"])), 5),
                }
            )
            ablation_rows.append(
                {
                    "ablation": "quantization",
                    "variant": "FP32_k16",
                    "auroc": round(float(roc_auc_score(y_te, _score_matrix(sess_fp32, X_te))), 5),
                    "fpr_at_alpha_0p01": round(
                        float(
                            np.mean(
                                _score_matrix(sess_fp32, X_te)[y_te == 0] >= _get_threshold(_score_matrix(sess_fp32, X_cal), "EVT", 0.01)
                            )
                        ),
                        5,
                    ),
                }
            )
            ablation_rows.append(
                {
                    "ablation": "quantization",
                    "variant": "INT8_reduce_range_True_k16",
                    "auroc": round(float(roc_auc_score(y_te, sc_te_rr)), 5),
                    "fpr_at_alpha_0p01": round(float(np.mean(sc_te_rr[y_te == 0] >= thrs["1p0"])), 5),
                }
            )
            for meth in ("EVT", "SplitConformal", "Mean3Sigma"):
                tm = _get_threshold(sc_cal_rr, meth, 0.01)
                ablation_rows.append(
                    {
                        "ablation": "threshold_method",
                        "variant": f"{meth}_k16_alpha0p01",
                        "auroc": round(float(roc_auc_score(y_te, sc_te_rr)), 5),
                        "fpr_at_alpha_0p01": round(float(np.mean(sc_te_rr[y_te == 0] >= tm)), 5),
                    }
                )
        if k == 8:
            # With vs without log-IAT normalisation
            X_tr_raw_iat = _unnorm_iat_matrix(tr_k, 8)
            X_va_raw_iat = _unnorm_iat_matrix(va_k, 8)
            X_cal_raw_iat = _unnorm_iat_matrix(cal_k, 8)
            X_te_raw_iat = _unnorm_iat_matrix(te_k, 8)
            _, _, i8_raw_b, _ = _train_and_export(X_tr_raw_iat, X_va_raw_iat, epochs=epochs, seed=42, reduce_range=True)
            s_raw = _ort_session(i8_raw_b)
            sc_raw_te = _score_matrix(s_raw, X_te_raw_iat)
            t_raw = _get_threshold(_score_matrix(s_raw, X_cal_raw_iat), "EVT", 0.01)
            ablation_rows.append(
                {
                    "ablation": "log_iat_norm",
                    "variant": "with_div7_norm_k8",
                    "auroc": round(float(roc_auc_score(y_te, sc_te_rr)), 5),
                    "fpr_at_alpha_0p01": round(float(np.mean(sc_te_rr[y_te == 0] >= thrs["1p0"])), 5),
                }
            )
            ablation_rows.append(
                {
                    "ablation": "log_iat_norm",
                    "variant": "without_div7_norm_k8",
                    "auroc": round(float(roc_auc_score(y_te, sc_raw_te)), 5),
                    "fpr_at_alpha_0p01": round(float(np.mean(sc_raw_te[y_te == 0] >= t_raw)), 5),
                }
            )

    # Progressive [4, 8, 16] end-to-end bootstrap on ALL te_df flows
    prog_scores = np.zeros(len(te_df), dtype=np.float64)
    prog_pred = np.zeros(len(te_df), dtype=np.int64)
    for k in (4, 8, 16):
        sess_k, _, tau_k = ckpt_models[k]
        reach = (te_df["raw_valid_len"].to_numpy() >= k) & (prog_pred == 0)
        if reach.any():
            Xk = recompute_early_matrix_for_k(te_df.loc[reach], k)
            sck = _score_matrix(sess_k, Xk)
            prog_scores[reach] = np.maximum(prog_scores[reach], sck / max(1e-9, tau_k))
            prog_pred[reach] = (sck >= tau_k).astype(np.int64)
    y_all = te_df["is_attack"].to_numpy(dtype=np.int64)
    s_all = te_df["session_id"].astype(str).to_numpy()
    for row in _boot_ci_auroc_and_recalls(y_all, prog_scores, s_all, {"alpha_eq_0p01": 1.0}, n_boot=n_boot, seed=42):
        row["checkpoint"] = "progressive_4_8_16_equal"
        row["source"] = "synthetic-smoke" if smoke else "real-offline"
        boot_rows.append(row)
    ablation_rows.append(
        {
            "ablation": "early_exit",
            "variant": "progressive_4_8_16_equal",
            "auroc": round(float(roc_auc_score(y_all, prog_scores)), 5),
            "fpr_at_alpha_0p01": round(float(np.mean(prog_pred[y_all == 0] == 1)), 5),
        }
    )

    # Drift-guard ablation row pulled from verified real drift replay CSV if present
    drf_csv = REPO_ROOT / "demo" / "evidence" / "real" / "results_drift_replay.csv"
    if not smoke and drf_csv.exists():
        drf = pd.read_csv(drf_csv)
        for scen in ("Real_S3_SingleDevice_Poison", "Real_S4_Coordinated_Poison"):
            for meth in ("plain_adwin_retrain", "guarded_G1_G4"):
                sub = drf[(drf["scenario"] == scen) & (drf["method"] == meth)]
                if len(sub):
                    ablation_rows.append(
                        {
                            "ablation": "drift_guard",
                            "variant": f"{scen}:{meth}",
                            "auroc": float("nan"),
                            "fpr_at_alpha_0p01": round(float(sub.iloc[0]["post_shift_clean_benign_fpr"]), 5),
                            "canary_tpr": round(float(sub.iloc[0]["post_shift_canary_tpr"]), 5),
                        }
                    )

    # 5. Leave-One-Capture-Out CV over all captures (k=8 benchmark)
    loco_rows: list[dict[str, Any]] = []
    caps = sorted(all_df["session_id"].unique().tolist())
    for held in caps:
        te_c = all_df[all_df["session_id"] == held]
        if (te_c["is_attack"] == 1).sum() == 0 or (te_c["is_attack"] == 0).sum() == 0:
            continue
        rest_ben = all_df[(all_df["session_id"] != held) & (all_df["is_attack"] == 0)].reset_index(drop=True)
        # Deterministic 75/25 train/calib split across remaining captures (and 10% of train for early-stop val)
        idx_cal = np.arange(len(rest_ben)) % 4 == 0
        tr_c_full = rest_ben.loc[~idx_cal].reset_index(drop=True)
        idx_va = np.arange(len(tr_c_full)) % 10 == 0
        tr_c = tr_c_full.loc[~idx_va]
        va_c = tr_c_full.loc[idx_va]
        cal_c = rest_ben.loc[idx_cal]
        tr_ck = tr_c[tr_c["raw_valid_len"] >= 8] if (tr_c["raw_valid_len"] >= 8).sum() >= 20 else tr_c
        va_ck = va_c[va_c["raw_valid_len"] >= 8] if (va_c["raw_valid_len"] >= 8).sum() >= 20 else va_c
        cal_ck = cal_c[cal_c["raw_valid_len"] >= 8] if (cal_c["raw_valid_len"] >= 8).sum() >= 20 else cal_c
        te_ck = te_c[te_c["raw_valid_len"] >= 8] if (te_c["raw_valid_len"] >= 8).sum() >= 20 else te_c
        if (te_ck["is_attack"] == 1).sum() == 0 or (te_ck["is_attack"] == 0).sum() == 0:
            continue
        _, _, i8_b, _ = _train_and_export(
            recompute_early_matrix_for_k(tr_ck, 8),
            recompute_early_matrix_for_k(va_ck, 8),
            epochs=10 if smoke else 50,
            seed=42,
            reduce_range=True,
        )
        sess_c = _ort_session(i8_b)
        tau_c = _get_threshold(_score_matrix(sess_c, recompute_early_matrix_for_k(cal_ck, 8)), "EVT", 0.01)
        sc_tc = _score_matrix(sess_c, recompute_early_matrix_for_k(te_ck, 8))
        yc = te_ck["is_attack"].to_numpy(dtype=np.int64)
        loco_rows.append(
            {
                "held_out_capture": str(held),
                "n_benign": int((yc == 0).sum()),
                "n_c2": int((yc == 1).sum()),
                "auroc_k8": round(float(roc_auc_score(yc, sc_tc)), 5),
                "recall_at_evt_0p01": round(float(np.mean(sc_tc[yc == 1] >= tau_c)), 5),
                "achieved_fpr_at_evt_0p01": round(float(np.mean(sc_tc[yc == 0] >= tau_c)), 5),
            }
        )

    elapsed_s = round(time.perf_counter() - t_start, 2)
    pd.DataFrame(boot_rows).to_csv(out_dir / "bootstrap_cis.csv", index=False)
    pd.DataFrame(loco_rows).to_csv(out_dir / "loco_cv.csv", index=False)
    pd.DataFrame(quant_rows).to_csv(out_dir / "quantization_calibration_rr.csv", index=False)
    pd.DataFrame(ablation_rows).to_csv(out_dir / "ablations_6way.csv", index=False)
    pd.DataFrame(cross_rows).to_csv(out_dir / "cross_domain_final.csv", index=False)
    cost_info["total_runtime_s"] = elapsed_s
    (out_dir / "windows_cpu_cost.json").write_text(json.dumps(cost_info, indent=2), encoding="utf-8")

    if not smoke:
        _write_tracka_final_md(boot_rows, loco_rows, quant_rows, ablation_rows, cross_rows, cost_info, elapsed_s)
    return {"elapsed_s": elapsed_s, "out_dir": str(out_dir), "boot_rows": len(boot_rows), "loco_folds": len(loco_rows)}


def _write_tracka_final_md(
    boot_rows: list[dict[str, Any]],
    loco_rows: list[dict[str, Any]],
    quant_rows: list[dict[str, Any]],
    ablation_rows: list[dict[str, Any]],
    cross_rows: list[dict[str, Any]],
    cost_info: dict[str, Any],
    elapsed_s: float,
) -> None:
    lines = [
        "# Track A Final Offline Reproduction (`docs/RESULTS_TRACKA_FINAL.md`)",
        "",
        f"> **Command:** `python -m ips.reproduce_offline --real` | **Runtime:** `{elapsed_s:.2f} s` | **Protocol:** `docs/EVAL_PROTOCOL_FINAL.md` (`956317e`).",
        "> **Evidence Class:** `REAL PUBLIC DATA — lab-emulated, one C2 family (Merlin), offline` (`V1/V3-offline`). CPU latency measured on **x86 Windows host (NOT on-device)**.",
        "",
        "## 1. 1,000-Resample Bootstrap 95% CIs (`seed = 42`)",
        "",
        "| Checkpoint | Level | AUROC [95% CI] | Recall@0.1% / @1% / @5% |",
        "| --- | --- | --- | --- |",
    ]
    for r in boot_rows:
        if "recall_0p1" in r:
            rec_s = f"{r['recall_0p1']:.3f} [{r['recall_0p1_ci_lo']:.3f},{r['recall_0p1_ci_hi']:.3f}] / {r['recall_1p0']:.3f} [{r['recall_1p0_ci_lo']:.3f},{r['recall_1p0_ci_hi']:.3f}] / {r['recall_5p0']:.3f} [{r['recall_5p0_ci_lo']:.3f},{r['recall_5p0_ci_hi']:.3f}]"
        else:
            rec_s = (
                f"prog@1%: {r['recall_alpha_eq_0p01']:.3f} [{r['recall_alpha_eq_0p01_ci_lo']:.3f},{r['recall_alpha_eq_0p01_ci_hi']:.3f}]"
            )
        lines.append(
            f"| `{r['checkpoint']}` | `{r['bootstrap_level']}` | {r['auroc']:.4f} [{r['auroc_ci_lo']:.4f}, {r['auroc_ci_hi']:.4f}] | {rec_s} |"
        )

    lines.extend(
        [
            "",
            "## 2. 12-Capture Leave-One-Capture-Out (LOCO) CV (`k = 8`, `INT8 reduce_range=True`)",
            "",
            "| Held-Out Capture | n Benign | n C2 | AUROC | Recall@EVT(0.01) | Achieved FPR |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in loco_rows:
        lines.append(
            f"| `{r['held_out_capture']}` | {r['n_benign']} | {r['n_c2']} | {r['auroc_k8']:.4f} | {r['recall_at_evt_0p01']:.4f} | {r['achieved_fpr_at_evt_0p01']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## 3. INT8 (`reduce_range=True/False`) vs FP32 & Threshold Calibration (`k = 16`, `α = 0.01`)",
            "",
            "| Quant | Size (KB) | Method | Nominal α | Achieved FPR | Achieved TPR | AUROC |",
            "| --- | ---: | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in quant_rows:
        if r["checkpoint"] == "k=16" and r["nominal_alpha"] == 0.01:
            lines.append(
                f"| `{r['quant']}` | {r['size_kb']:.2f} | `{r['method']}` | {r['nominal_alpha']:.3f} | {r['achieved_fpr']:.5f} | {r['achieved_tpr']:.4f} | {r['auroc']:.5f} |"
            )

    lines.extend(
        [
            "",
            "## 4. Six-Way Ablation Summary",
            "",
            "| Ablation | Variant | AUROC | FPR@α=0.01 | Canary TPR |",
            "| --- | --- | ---: | ---: | ---: |",
        ]
    )
    for r in ablation_rows:
        ct = f"{r['canary_tpr']:.4f}" if "canary_tpr" in r else "—"
        au = f"{r['auroc']:.5f}" if pd.notna(r["auroc"]) else "—"
        lines.append(f"| `{r['ablation']}` | `{r['variant']}` | {au} | {r['fpr_at_alpha_0p01']:.5f} | {ct} |")

    lines.extend(
        [
            "",
            "## 5. Cross-Domain Zero-Shot (`TQH-C2 D -> IoT-23`, `k = 8, 16`)",
            "",
            "| Checkpoint | Capture | n | FPR@α=0.01 | KS vs TQH Benign | Median Score |",
            "| --- | --- | ---: | ---: | ---: | ---: |",
        ]
    )
    for r in cross_rows:
        if r["checkpoint"] in {"k=8", "k=16"}:
            lines.append(
                f"| `{r['checkpoint']}` | `{r['target_capture']}` | {r['n_flows']} | {r['zero_shot_fpr_alpha_0p01']:.4f} | {r['ks_stat_vs_tqh_benign']:.4f} | {r['median_score']:.4f} |"
            )

    lines.extend(
        [
            "",
            "## 6. Windows CPU Cost (`x86 Windows host, NOT on-device`)",
            "",
            "| Checkpoint | Params | INT8 KB | FP32 KB | b1 p50 (µs) | b1 p99 (µs) | Throughput (flows/s) |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for ck, info in cost_info["checkpoints"].items():
        lines.append(
            f"| `{ck}` | {info['params']} | {info['int8_rr_kb']:.2f} | {info['fp32_kb']:.2f} | {info['batch1_p50_us']:.1f} | {info['batch1_p99_us']:.1f} | {info['batch_throughput_flows_per_s']:.0f} |"
        )
    lines.extend(
        [
            "",
            "## 7. P14.1 Reconciliation: Why P13 `k=4` (`0.7487`) Differed from P10 (`0.9658`)",
            "",
            "See raw 5-seed (`42..46`) ablation evidence in [`demo/evidence/real/p14_k4_reconciliation.csv`](../demo/evidence/real/p14_k4_reconciliation.csv).",
            "",
            "- **Splits, labels, and feature matrices:** Identical (`max_abs_diff = 0.00000000` for `k=4, 8, 16`).",
            "- **Root cause (under-optimization regression in P13):** `ips/reproduce_offline.py` previously duplicated training with `epochs=20`, `batch_size=128`, `lr=3e-3`, `weight_decay=0.0` (`480` optimizer steps, no val early stopping, `D->32->8->32->D`), whereas canonical P10 `ips.models.train.train_autoencoder()` uses `epochs=50`, `batch_size=64`, `lr=4e-3`, `weight_decay=1e-5` (`2,400` optimizer steps — 5× more updates, early stopping on `val_benign`, `D->32->16->8->16->32->D`).",
            "- **5-seed comparison (`k=4`, `INT8`):** Exact P10 = `0.9658 ± 0.0059` (seed 42: `0.9684`) vs old P13 = `0.8551 ± 0.0725` (seed 42: `0.7487` — unlucky seed under 480 steps). Loss reduction (`per_flow` vs `global`), input masking, and quantization (`reduce_range`) had near-zero effect (`0.8497–0.8551`). Toggling `epochs=50 + batch_size=64` on P13 immediately recovered `0.9672 ± 0.0042`.",
            "- **Fix applied (no test-based architecture tuning):** `ips/reproduce_offline.py` now reuses canonical `ips.models.train.train_autoencoder()` and `export_to_onnx()`. Although `D->32->8->32->D` at 50 epochs scored `0.9862 ± 0.0083`, architecture was **not** changed after seeing test scores (Rule R5). Before/after single-seed (`42`) comparison against old P13 (tables above show new canonical P10-aligned values): **improved** `k=4` AUROC `0.7487 -> 0.9680`, `k=8` AUROC `0.9951 -> 0.9965` (Recall@0.1% `0.316 -> 0.625`), `progressive` AUROC `0.9656 -> 0.9710` (FPR `0.01656 -> 0.00695`); **worse** `k=4` Recall@0.1% `0.005 -> 0.000`, `k=16` all-flows masked AUROC `0.96308 -> 0.94146` (FPR `0.14437 -> 0.19834`), `k=16` `Mean3Sigma` FPR `0.00834 -> 0.02294`, zero-shot `IoT-23` `k=8` FPR `0.9858 -> 1.0000`, and `k=16` INT8 size `9.59 -> 14.82 KB`.",
            "",
        ]
    )
    (REPO_ROOT / "docs" / "RESULTS_TRACKA_FINAL.md").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Single-command Track A offline reproduction (Prompt 13 C1)")
    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument("--smoke", action="store_true", help="Run fast check on synthetic smoke fixture (NOT a result)")
    g.add_argument("--real", action="store_true", help="Run full reproduction on processed real data")
    parser.add_argument("--data-dir", default=r"D:\ips_data\processed")
    parser.add_argument("--out-dir", default=None)
    parser.add_argument("--n-boot", type=int, default=1000)
    args = parser.parse_args()

    out_dir = (
        Path(args.out_dir)
        if args.out_dir
        else (REPO_ROOT / "results" / "smoke" / "c1_check" if args.smoke else REPO_ROOT / "demo" / "evidence" / "real" / "final_offline")
    )
    res = run_reproduction(smoke=args.smoke, data_dir=Path(args.data_dir), out_dir=out_dir, n_boot=50 if args.smoke else args.n_boot)
    print(f"[DONE] reproduce_offline (smoke={args.smoke}): {res}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
