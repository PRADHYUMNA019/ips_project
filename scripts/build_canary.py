#!/usr/bin/env python3
"""Scores of known C2 flows from the VALIDATION split, used by the guard's G4 check (never the test split).

python3 scripts/build_canary.py --data ~/ips_data/processed/tqh_c2_d_val.parquet
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import pandas as pd

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.engine.engine import IPSEngine, MockBPFBackend, apply_default_model_dir  # noqa: E402
from ips.engine.schema import load_system_config  # noqa: E402
from ips.eval.replay import profile_from_row, score_window  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", required=True, help="tqh_c2_d_val.parquet")
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"))
    ap.add_argument("--out", default=str(REPO / "results" / "canary" / "canary.json"))
    args = ap.parse_args()
    path = Path(args.data).expanduser()
    if "test" in path.name:
        print("ERROR: the canary set must not come from a test split", file=sys.stderr)
        return 2

    cfg = load_system_config()
    apply_default_model_dir(cfg, args.model_dir)
    engine = IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]))
    if not engine.models_complete():
        print(f"ERROR: models not loaded: {engine.load_warnings}", file=sys.stderr)
        return 2
    df = pd.read_parquet(path)
    attacks = df[df["is_attack"] == 1]
    scores: dict[str, list[float]] = {}
    for idx in range(len(attacks)):
        prof = profile_from_row(attacks.iloc[idx], idx)
        for k, value in score_window(engine, prof["sizes"], prof["dirs"], prof["gaps_ms"]).items():
            scores.setdefault(k, []).append(value)
    if not scores:
        print("ERROR: no attack flow reaches a checkpoint", file=sys.stderr)
        return 1
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"source_file": path.name, "scores": scores}), encoding="utf-8")
    print(f"[*] wrote {out}: " + ", ".join(f"checkpoint {k}: {len(v)} attack scores" for k, v in scores.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
