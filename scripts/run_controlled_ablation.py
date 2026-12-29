#!/usr/bin/env python3
"""Ablation that changes one setting at a time. Rules: docs/PREREG_ABLATION.md. Exploratory.

python scripts/run_controlled_ablation.py --data-root D:\\ips_data     (real data)
python scripts/run_controlled_ablation.py --smoke                      (synthetic, checks the code only)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import auc, precision_recall_curve, roc_auc_score

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.features import build_valid_mask_matrix  # noqa: E402
from ips.models.eval_offline import score_onnx_model  # noqa: E402
from ips.models.evt import fit_evt_threshold  # noqa: E402
from ips.models.quantize import export_to_onnx, quantize_to_int8  # noqa: E402
from ips.models.train import extract_matrix_from_df, train_autoencoder  # noqa: E402

SEEDS = (42, 43, 44, 45, 46)
CHECKPOINTS = (4, 8, 16)
VARIANTS = ("full", "no_mask", "raw_iat")
METRICS = ("auroc", "auprc", "tpr_1e3", "fpr_1e3", "tpr_1e2", "fpr_1e2")


def matrix(df: pd.DataFrame, k: int, variant: str) -> np.ndarray:
    x, _, names = extract_matrix_from_df(df, early_n=k)
    x = x.copy()
    if variant == "raw_iat":
        for i, name in enumerate(names):
            if name.startswith("log_iat_") or name == "mean_log_iat":
                x[:, i] *= 7.0
            elif name == "std_log_iat":
                x[:, i] *= 3.0
    return x


def score(path: str, x: np.ndarray, masked: bool) -> np.ndarray:
    if masked:
        return score_onnx_model(path, x)
    import onnxruntime as ort

    sess = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    out = sess.run(None, {sess.get_inputs()[0].name: x.astype(np.float32)})[0]
    return np.mean((x.astype(np.float32) - out) ** 2, axis=1)


def metrics(y: np.ndarray, cal: np.ndarray, test: np.ndarray) -> dict[str, float]:
    precision, recall, _ = precision_recall_curve(y, test)
    res = {"auroc": float(roc_auc_score(y, test)), "auprc": float(auc(recall, precision))}
    for suffix, target in (("1e3", 0.001), ("1e2", 0.01)):
        alert = test >= fit_evt_threshold(cal, target_fpr=target)["threshold"]
        res[f"tpr_{suffix}"] = float(alert[y == 1].mean())
        res[f"fpr_{suffix}"] = float(alert[y == 0].mean())
    return res


def load(args: argparse.Namespace) -> dict[str, pd.DataFrame]:
    if args.smoke:
        from ips.smoke.synth import generate_smoke_dataset

        tmp = Path(tempfile.mkdtemp())
        sizes = {"train": (600, 0), "val": (200, 0), "calib": (400, 0), "test": (300, 80)}
        return {
            name: generate_smoke_dataset(n_benign=b, n_attack=a, early_n=16, session_id=f"smoke_{name}", out_csv=str(tmp / f"{name}.csv"))
            for name, (b, a) in sizes.items()
        }
    from ips.data.build_splits import load_test_split

    proc = Path(args.data_root) / "processed"
    paths = {name: proc / f"tqh_c2_d_{name}.parquet" for name in ("train", "val", "calib", "test")}
    missing = [str(p) for p in paths.values() if not p.exists()]
    if missing:
        raise FileNotFoundError(f"missing processed data: {missing}")
    frames = {name: pd.read_parquet(paths[name]) for name in ("train", "val", "calib")}
    frames["test"] = load_test_split(str(paths["test"]), purpose="exploratory controlled ablation")
    return frames


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-root", default=os.environ.get("IPS_DATA_ROOT", r"D:\ips_data"))
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--epochs", type=int, default=50)
    ap.add_argument("--seeds", type=int, nargs="+", default=list(SEEDS))
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()
    default_name = "ablation_controlled_smoke" if args.smoke else "ablation_controlled"
    out = args.out or REPO / "results" / "exploratory" / default_name

    try:
        frames = load(args)
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    val = frames["val"][frames["val"]["is_attack"] == 0]
    test = frames["test"]

    rows = []
    with tempfile.TemporaryDirectory() as work:
        for k in CHECKPOINTS:
            tr, va, ca = (d[d["raw_valid_len"] >= k] for d in (frames["train"], val, frames["calib"]))
            te = {"all_flows": test, "reach_k": test[test["raw_valid_len"] >= k]}
            for variant in VARIANTS:
                masked = variant != "no_mask"
                x_tr, x_va, x_ca = (matrix(d, k, variant) for d in (tr, va, ca))
                if masked:
                    build_valid_mask_matrix(x_tr)  # fails early if the valid_len column is unusable
                for seed in args.seeds:
                    model, _ = train_autoencoder(x_tr, x_va, input_dim=x_tr.shape[1], epochs=args.epochs, seed=seed, apply_flow_mask=masked)
                    fp32 = os.path.join(work, f"{variant}_k{k}_s{seed}.onnx")
                    int8 = os.path.join(work, f"{variant}_k{k}_s{seed}_int8.onnx")
                    export_to_onnx(model, x_tr.shape[1], fp32)
                    quantize_to_int8(fp32, int8)
                    cal = score(int8, x_ca, masked)
                    for subset, frame in te.items():
                        y = frame["is_attack"].to_numpy(dtype=int)
                        res = metrics(y, cal, score(int8, matrix(frame, k, variant), masked))
                        rows.append({"checkpoint_k": k, "variant": variant, "seed": seed, "subset": subset, **res})
                    print(f"[*] done k={k} {variant} seed={seed}", flush=True)

    per_seed = pd.DataFrame(rows)
    out.mkdir(parents=True, exist_ok=True)
    per_seed.to_csv(out / "per_seed.csv", index=False)

    keys = ["checkpoint_k", "subset", "seed"]
    base = per_seed[per_seed["variant"] == "full"].set_index(keys)
    summary = []
    for (k, subset, variant), group in per_seed.groupby(["checkpoint_k", "subset", "variant"]):
        group = group.set_index(keys)
        for metric in METRICS:
            delta = group[metric] - base.loc[group.index, metric]
            if variant == "full":
                verdict = "reference"
            elif (delta == 0).all():
                verdict = "identical to full"
            elif (delta > 0).all():
                verdict = "higher than full in all seeds"
            elif (delta < 0).all():
                verdict = "lower than full in all seeds"
            else:
                verdict = "no consistent effect"
            summary.append(
                {
                    "checkpoint_k": k,
                    "subset": subset,
                    "variant": variant,
                    "metric": metric,
                    "mean": group[metric].mean(),
                    "std": group[metric].std(ddof=0),
                    "delta_mean": delta.mean(),
                    "verdict": verdict,
                }
            )
    pd.DataFrame(summary).to_csv(out / "summary.csv", index=False)

    git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True, check=False)
    manifest = {
        "evidence": "SMOKE (synthetic data)" if args.smoke else "REAL data, EXPLORATORY",
        "git_commit": git.stdout.strip(),
        "epochs": args.epochs,
        "seeds": args.seeds,
        "rows": {name: int(len(frame)) for name, frame in frames.items()},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[OK] {manifest['evidence']}: wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
