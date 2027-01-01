#!/usr/bin/env python3
"""Are there enough benign calibration flows for site training? Run this right after the captures.

python3 scripts/check_site_captures.py results/site/train/L1/rep2_events.jsonl results/site/train/L1/rep3_events.jsonl
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from train_site_model import TARGETS, required_flows  # noqa: E402

from ips.eval.live_detection import ATTACKER_IP  # noqa: E402
from ips.eval.site import CHECKPOINTS, read_flows  # noqa: E402


def sample_report(counts: dict[int, int]) -> tuple[list[str], bool]:
    """One line per checkpoint, target and allocation; False if the equal allocation is not supported."""
    lines, ok = [], True
    for k in CHECKPOINTS:
        for target in TARGETS.values():
            for scheme in ("equal", "front_loaded"):
                need = required_flows(target, scheme, k)
                enough = counts.get(k, 0) >= need
                ok &= enough or scheme != "equal"
                lines.append(f"k={k:2d} target {target} {scheme:12s}: {counts.get(k, 0)} of {need} {'ok' if enough else 'NOT ENOUGH'}")
    return lines, bool(ok)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("events", nargs="+", type=Path, help="calibration *_events.jsonl files")
    args = ap.parse_args()
    missing = [str(p) for p in args.events if not p.is_file()]
    if missing:
        print(f"ERROR: not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    flows = read_flows(args.events, exclude_ip=ATTACKER_IP).values()
    lines, ok = sample_report({k: sum(k in f for f in flows) for k in CHECKPOINTS})
    print("\n".join(lines))
    print("Equal allocation (used by the engine and the evaluation): " + ("supported" if ok else "NOT supported, capture more"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
