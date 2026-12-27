#!/usr/bin/env python3
"""Recalibrate the alert thresholds on this site's own benign traffic. Models are copied, not retrained.

Input is the engine telemetry of an OBSERVE-mode run that contained no attacks. The result goes to a new model
directory; artifacts/models_v1 is never changed. Evaluate it on a LATER run, not on the one used here.

  python3 scripts/calibrate_site.py results/live_detection/<run>/L1/rep1_telemetry.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.models.evt import allocate_checkpoint_alpha_budget, compute_split_conformal_threshold  # noqa: E402

TARGETS = {"1e2": 0.01, "1e3": 0.001}


def read_scores(paths: list[Path]) -> dict[int, list[float]]:
    scores: dict[int, list[float]] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            if "score" not in rec:
                continue
            if rec.get("mode") != "observe":
                raise ValueError(f"{path}: calibration needs an observe-mode run (found mode={rec.get('mode')!r})")
            scores.setdefault(int(rec["checkpoint_n"]), []).append(float(rec["score"]))
    return scores


def recalibrate(manifest: dict, scores: dict[int, list[float]]) -> list[str]:
    """Replace each threshold that has enough samples; keep the original otherwise. Returns what was replaced."""
    checkpoints = [int(k) for k in manifest["checkpoints"]]
    done = []
    for suffix, fpr in TARGETS.items():
        for scheme, prefix in (("equal", "tau_equal_"), ("front_loaded", "tau_front_")):
            alphas = allocate_checkpoint_alpha_budget(fpr, checkpoints, scheme=scheme)
            for k in checkpoints:
                info = manifest["checkpoint_models"][str(k)]
                res = compute_split_conformal_threshold(np.asarray(scores.get(k, [])), alphas[k])
                if prefix + suffix in info and res["valid_regime"]:
                    info[prefix + suffix] = res["threshold"]
                    done.append(f"{prefix}{suffix} at checkpoint {k} (n={res['n_calib']})")
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("telemetry", nargs="+", type=Path, help="*_telemetry.jsonl from benign observe-mode runs")
    ap.add_argument("--model-dir", type=Path, default=REPO / "artifacts" / "models_v1")
    ap.add_argument("--out", type=Path, default=REPO / "results" / "models_site")
    args = ap.parse_args()
    if args.out.resolve() == args.model_dir.resolve():
        print("ERROR: --out must differ from --model-dir", file=sys.stderr)
        return 2
    try:
        scores = read_scores(args.telemetry)
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    manifest = json.loads((args.model_dir / "manifest.json").read_text(encoding="utf-8"))
    done = recalibrate(manifest, scores)
    counts = {k: len(v) for k, v in sorted(scores.items())}
    if not done:
        print(f"ERROR: too few benign scores to calibrate anything: {counts}. The 1 % target needs about 300 per "
              "checkpoint, the 0.1 % target about 3000.", file=sys.stderr)  # fmt: skip
        return 1

    args.out.mkdir(parents=True, exist_ok=True)
    for k, info in manifest["checkpoint_models"].items():
        shutil.copy(args.model_dir / info["onnx_int8_file"], args.out / info["onnx_int8_file"])
        anchor = args.out / f"calib_scores_k{k}.npy"
        if scores.get(int(k)):
            np.save(anchor, np.asarray(scores[int(k)], dtype=np.float32))
        else:
            shutil.copy(args.model_dir / anchor.name, anchor)
    manifest["site_calibration"] = {
        "evidence": "EXPLORATORY: added after the pre-registration",
        "sources": [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in args.telemetry],
        "scores_per_checkpoint": counts,
        "replaced": done,
    }
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[*] benign scores per checkpoint: {counts}")
    for line in done:
        print(f"    replaced {line}")
    for k in manifest["checkpoints"]:
        info = manifest["checkpoint_models"][str(k)]
        print(f"    checkpoint {k}: 1 % threshold {info['tau_equal_1e2']:.4f}, 0.1 % threshold {info['tau_equal_1e3']:.4f}")
    print(f"[*] wrote {args.out}. Use it with --model-dir {args.out}, then measure detection again: a higher "
          "threshold can also miss attacks.")  # fmt: skip
    return 0


if __name__ == "__main__":
    sys.exit(main())
