#!/usr/bin/env python3
"""EXPLORATORY comparison at the SAME false-positive rate: progressive 4/8/16, single checkpoints, One-Class SVM.

Added after the test results were already known. The operating point is set on the test benign flows, so these
are points on each method's ROC curve, not a calibrated deployment result. Every test read is logged.

  python3 scripts/compare_matched_fpr.py --processed ~/ips_data/processed
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.data.build_splits import load_test_split  # noqa: E402
from ips.engine.engine import IPSEngine, MockBPFBackend, apply_default_model_dir  # noqa: E402
from ips.engine.schema import load_system_config  # noqa: E402
from ips.eval.replay import profile_from_row, score_window  # noqa: E402
from ips.features import build_early_vector  # noqa: E402

CHECKPOINTS = (4, 8, 16)
TARGET_FPRS = (0.001, 0.005, 0.01, 0.02)


def rows(df: pd.DataFrame) -> list[dict]:
    return [profile_from_row(df.iloc[i], i) for i in range(len(df))]


def vectors(profiles: list[dict], k: int) -> tuple[np.ndarray, np.ndarray]:
    """Feature matrix of the flows that reach checkpoint k, and which flows those are."""
    reach = np.array([len(p["sizes"]) >= k for p in profiles])
    X = [
        build_early_vector(p["original"]["sizes"][:k], p["dirs"][:k], p["original"]["gaps_ms"][: k - 1], early_n=k)
        for p, r in zip(profiles, reach)
        if r
    ]
    return np.asarray(X), reach


def recall_at_fpr(stat: np.ndarray, is_attack: np.ndarray, fpr: float) -> tuple[float, float]:
    """(recall, achieved false-positive rate) when the cut is the largest one that keeps benign FPR <= fpr."""
    benign = np.sort(stat[~is_attack])
    allowed = int(np.floor(fpr * len(benign)))
    cut = benign[len(benign) - allowed - 1]
    return float(np.mean(stat[is_attack] > cut)), float(np.mean(benign > cut))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--processed", required=True, type=Path, help="folder with tqh_c2_d_train/test.parquet")
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"))
    ap.add_argument("--out", type=Path, default=REPO / "results" / "exploratory" / "matched_fpr.json")
    args = ap.parse_args()
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import OneClassSVM

    cfg = load_system_config()
    apply_default_model_dir(cfg, args.model_dir)
    engine = IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=list(CHECKPOINTS)))
    if not engine.models_complete():
        print(f"ERROR: models not loaded: {engine.load_warnings}", file=sys.stderr)
        return 2
    manifest = json.loads((Path(args.model_dir) / "manifest.json").read_text(encoding="utf-8"))
    taus = {k: manifest["checkpoint_models"][str(k)]["tau_equal_1e2"] for k in CHECKPOINTS}

    data = args.processed.expanduser()
    train = pd.read_parquet(data / "tqh_c2_d_train.parquet")
    train = train[train["is_attack"] == 0]
    test = rows(load_test_split(str(data / "tqh_c2_d_test.parquet"), purpose="exploratory matched-FPR comparison"))
    y = np.array([p["is_attack"] == 1 for p in test])

    scores = [score_window(engine, p["original"]["sizes"], p["dirs"], p["original"]["gaps_ms"]) for p in test]
    stats = {"progressive 4/8/16": np.array([max((s[str(k)] / taus[k] for k in CHECKPOINTS if str(k) in s), default=0.0) for s in scores])}
    for k in CHECKPOINTS:
        stats[f"autoencoder, checkpoint {k} only"] = np.array([s.get(str(k), 0.0) for s in scores])
    train_rows = rows(train)
    for k in (4, 8):
        X_train, _ = vectors(train_rows, k)
        X_test, reach = vectors(test, k)
        scaler = StandardScaler().fit(X_train)
        model = OneClassSVM(kernel="rbf", nu=0.05, gamma="scale").fit(scaler.transform(X_train))
        stat = np.full(len(test), -np.inf)  # a flow too short for the checkpoint is never flagged
        stat[reach] = -model.decision_function(scaler.transform(X_test))
        stats[f"One-Class SVM, checkpoint {k} only ({len(model.support_vectors_)} support vectors)"] = stat

    result = {"label": "EXPLORATORY, post-hoc", "n_benign": int((~y).sum()), "n_attack": int(y.sum()), "methods": {}}
    print(f"EXPLORATORY. Recall at the same false-positive rate ({result['n_benign']} benign, {result['n_attack']} attack flows)")
    for name, stat in stats.items():
        points = {str(f): recall_at_fpr(stat, y, f) for f in TARGET_FPRS}
        result["methods"][name] = {f: {"recall": r, "achieved_fpr": a} for f, (r, a) in points.items()}
        print(f"  {name:55s} " + "  ".join(f"FPR<={f}: {r:.3f}" for f, (r, _) in points.items()))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"[*] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
