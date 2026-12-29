#!/usr/bin/env python3
"""Turn an evaluation of site captures into a qualification file for enforce mode.

  python3 scripts/evaluate_site_model.py --arm site=DIR --benign ... --attacks ... --out eval.json
  python3 scripts/qualify_site.py eval.json --arm site --model-dir DIR --out qualification.json
  python3 -m ips.engine --mode enforce --model-dir DIR --qualification qualification.json

Use attacks for this gate that are not the ones in your final test.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.engine.qualification import PRIMARY_TARGET, judge, model_fingerprint  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("evaluation", type=Path)
    ap.add_argument("--arm", required=True)
    ap.add_argument("--model-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    evaluation = json.loads(args.evaluation.read_text(encoding="utf-8"))
    if evaluation.get("extrapolated_thresholds", True):
        print("ERROR: this evaluation used extrapolated thresholds (--allow-evt); it cannot qualify a model", file=sys.stderr)
        return 2
    if args.arm not in evaluation["arms"]:
        print(f"ERROR: no arm {args.arm!r}; found {sorted(evaluation['arms'])}", file=sys.stderr)
        return 2
    fingerprint = model_fingerprint(args.model_dir)
    if evaluation.get("model_fingerprints", {}).get(args.arm) != fingerprint:
        print("ERROR: the evaluation was not made with the models in --model-dir", file=sys.stderr)
        return 2
    groups = {g: v for g, v in evaluation["arms"][args.arm][PRIMARY_TARGET].items() if g != "meets_criterion"}
    passed, reasons = judge(groups)
    args.out.write_text(
        json.dumps({"model_fingerprint": fingerprint, "passed": passed, "reasons": reasons, "results": groups}, indent=2) + "\n",
        encoding="utf-8",
    )
    print("QUALIFIED: enforce mode may be used" if passed else "NOT QUALIFIED: " + "; ".join(reasons))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
