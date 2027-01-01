#!/usr/bin/env python3
"""Train the three checkpoint autoencoders on this site's own benign traffic (engine *_events.jsonl).

Training and calibration must come from different captures, and neither may contain attacks. The result goes to a new
model directory; artifacts/models_v1 is never changed. Rules: docs/PREREG_SITE_TRAINING.md.

  python3 scripts/train_site_model.py --train A_events.jsonl --calib B_events.jsonl C_events.jsonl --out results/models_site_trained
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.eval.live_detection import ATTACKER_IP  # noqa: E402
from ips.eval.site import CHECKPOINTS, read_flows, score_each, stack  # noqa: E402
from ips.models.evt import allocate_checkpoint_alpha_budget, compute_split_conformal_threshold, fit_evt_threshold  # noqa: E402
from ips.models.quantize import export_to_onnx, quantize_to_int8  # noqa: E402
from ips.models.train import train_autoencoder  # noqa: E402

TARGETS = {"1e2": 0.01, "1e3": 0.001}


def threshold(scores: np.ndarray, alpha: float, allow_evt: bool) -> tuple[float, str]:
    conformal = compute_split_conformal_threshold(scores, alpha)
    if conformal["valid_regime"]:
        return float(conformal["threshold"]), "split_conformal"
    if not allow_evt:
        raise ValueError(f"{len(scores)} calibration flows are too few for a false alarm target of {alpha:.6f}; "
                         f"capture more benign traffic (at least {int(np.ceil(1 / alpha)) - 1})")  # fmt: skip
    return float(fit_evt_threshold(scores, target_fpr=alpha)["threshold"]), "evt_extrapolated"


def required_flows(target: float, scheme: str, k: int) -> int:
    """Calibration flows needed for a split-conformal threshold at this checkpoint."""
    alpha = allocate_checkpoint_alpha_budget(target, list(CHECKPOINTS), scheme=scheme)[k]
    return int(np.ceil(1 / alpha)) - 1


def set_thresholds(info: dict, scores: np.ndarray, k: int, allow_evt: bool) -> None:
    """Equal allocation is what the engine and the evaluation use, so it must be supported by the data.
    Front-loaded is optional: where the sample is too small it is left out and marked, never inherited from v1."""
    for suffix, target in TARGETS.items():
        info.pop(f"tau_evt_{suffix}", None)
        for scheme, prefix in (("equal", "tau_equal_"), ("front_loaded", "tau_front_")):
            alpha = allocate_checkpoint_alpha_budget(target, list(CHECKPOINTS), scheme=scheme)[k]
            try:
                value, method = threshold(scores, alpha, allow_evt)
            except ValueError:
                if scheme == "equal":
                    raise
                info.pop(prefix + suffix, None)
                info[prefix + suffix + "_method"] = f"unsupported: needs {required_flows(target, scheme, k)} flows"
                continue
            info[prefix + suffix] = value
            info[prefix + suffix + "_method"] = method


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--train", nargs="+", type=Path, required=True)
    ap.add_argument("--calib", nargs="+", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=REPO / "results" / "models_site_trained")
    ap.add_argument("--base-dir", type=Path, default=REPO / "artifacts" / "models_v1")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--epochs", type=int, default=50)
    ap.add_argument("--allow-evt", action="store_true", help="pilot only: extrapolate when calibration is too small")
    args = ap.parse_args()
    if args.out.resolve() == args.base_dir.resolve():
        print("ERROR: --out must differ from --base-dir", file=sys.stderr)
        return 2
    if {p.resolve() for p in args.train} & {p.resolve() for p in args.calib}:
        print("ERROR: training and calibration must be different captures", file=sys.stderr)
        return 2

    train = list(read_flows(args.train, exclude_ip=ATTACKER_IP).values())
    calib = list(read_flows(args.calib, exclude_ip=ATTACKER_IP).values())
    order = np.random.default_rng(args.seed).permutation(len(train))
    fit, val = [train[i] for i in order[: int(len(train) * 0.85)]], [train[i] for i in order[int(len(train) * 0.85) :]]

    manifest = json.loads((args.base_dir / "manifest.json").read_text(encoding="utf-8"))
    args.out.mkdir(parents=True, exist_ok=True)
    counts = {}
    for k in CHECKPOINTS:
        x_fit, x_val, x_cal = stack(fit, k), stack(val, k), stack(calib, k)
        counts[str(k)] = {"train": len(x_fit), "val": len(x_val), "calib": len(x_cal)}
        if min(len(x_fit), len(x_val), len(x_cal)) < 30:
            print(f"ERROR: too few flows reach checkpoint {k}: {counts[str(k)]}", file=sys.stderr)
            return 1
        model, _ = train_autoencoder(x_fit, x_val, input_dim=3 * k + 8, epochs=args.epochs, seed=args.seed + k)
        fp32, int8 = args.out / f"ae_ckpt_k{k}_fp32.onnx", args.out / f"ae_ckpt_k{k}_int8.onnx"
        export_to_onnx(model, 3 * k + 8, str(fp32))
        quantize_to_int8(str(fp32), str(int8))
        scores = score_each(str(int8), x_cal)
        np.save(args.out / f"calib_scores_k{k}.npy", np.asarray(scores, dtype=np.float32))
        info = manifest["checkpoint_models"][str(k)]
        info.pop("quantization", None)
        info.update(
            onnx_int8_file=int8.name, onnx_fp32_file=fp32.name, calib_scores_file=f"calib_scores_k{k}.npy",
            train_feature_mean=x_fit.mean(axis=0).tolist(), train_feature_std=x_fit.std(axis=0).tolist(),
        )  # fmt: skip
        try:
            set_thresholds(info, np.asarray(scores), k, args.allow_evt)
        except ValueError as exc:
            print(f"ERROR: checkpoint {k}: {exc}", file=sys.stderr)
            return 1

    manifest["data_source"] = "site benign traffic captured on the testbed (synthetic device generators)"
    manifest["seed"], manifest["epochs"] = args.seed, args.epochs
    manifest["site_training"] = {
        "flows": counts,
        "sources": {
            role: [{"file": str(p.name), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in paths]
            for role, paths in (("train", args.train), ("calib", args.calib))
        },  # fmt: skip
    }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[*] flows per checkpoint: {counts}")
    print(f"[*] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
