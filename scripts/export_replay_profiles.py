#!/usr/bin/env python3
"""Export a fixed sample of held-out TQH-C2 D test flows as replay profiles (logged in TEST_ACCESS.log).

Run as your normal user, before the root experiment run:
  python3 scripts/export_replay_profiles.py --data ~/ips_data/processed/tqh_c2_d_test.parquet
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.data.build_splits import load_test_split  # noqa: E402
from ips.engine.engine import IPSEngine, MockBPFBackend, apply_default_model_dir  # noqa: E402
from ips.engine.schema import load_system_config  # noqa: E402
from ips.eval.replay import profile_from_row, score_window, select_rows  # noqa: E402

SEED = 20261224


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data", required=True, help="tqh_c2_d_test.parquet")
    ap.add_argument("--out", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--per-class", type=int, default=200)
    ap.add_argument("--model-dir", default=str(REPO / "artifacts" / "models_v1"))
    args = ap.parse_args()

    cfg = load_system_config()
    apply_default_model_dir(cfg, args.model_dir)
    engine = IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]))
    if not engine.models_complete():
        print(f"ERROR: models not loaded: {engine.load_warnings}", file=sys.stderr)
        return 2

    path = Path(args.data).expanduser()
    df = load_test_split(str(path), purpose="live_replay_profile_export (docs/PREREG_LIVE_DETECTION.md)")
    profiles = []
    for idx, pos in enumerate(select_rows(df, args.per_class, SEED)):
        prof = profile_from_row(df.iloc[pos], idx)
        prof["offline_as_sent"] = score_window(engine, prof["sizes"], prof["dirs"], prof["gaps_ms"])
        orig = prof["original"]
        prof["offline_original"] = score_window(engine, orig["sizes"], prof["dirs"], orig["gaps_ms"])
        profiles.append(prof)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source_file": path.name,
        "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "seed": SEED,
        "per_class": args.per_class,
        "profiles": profiles,
    }
    out.write_text(json.dumps(payload), encoding="utf-8")
    n_c2 = sum(p["is_attack"] for p in profiles)
    short = sum(len(p["sizes"]) < 4 for p in profiles)
    print(f"[*] wrote {out}: {len(profiles)} flows ({n_c2} C2, {len(profiles) - n_c2} benign; {short} shorter than 4 packets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
