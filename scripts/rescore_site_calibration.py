#!/usr/bin/env python3
"""Re-threshold the logged scores of one live run with site-calibrated thresholds. Exploratory, post-hoc.

Thresholds come from calibrate_site.py on L1 rep1+rep2 of the same run. Models are unchanged and nothing is rerun.

  python3 scripts/calibrate_site.py <run>/L1/rep1_telemetry.jsonl <run>/L1/rep2_telemetry.jsonl --out /tmp/site
  python3 scripts/rescore_site_calibration.py <run> /tmp/site
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.eval.linux_pack import load_jsonl  # noqa: E402
from ips.eval.live_detection import ATTACKER_IP, flow_scores, thresholds  # noqa: E402
from ips.eval.replay import flagged  # noqa: E402


def attacker_flows(path: Path, base: int, count: int = 400) -> dict[int, dict[str, float]]:
    flows: dict[int, dict[str, float]] = {}
    for (ip, port, _), scores in flow_scores(load_jsonl(path)).items():
        if ip == ATTACKER_IP and 0 <= port - base < count:
            flows.setdefault(port - base, {}).update(scores)
    return flows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run", type=Path)
    ap.add_argument("site_model_dir", type=Path)
    ap.add_argument("--out", type=Path, default=REPO / "results" / "exploratory" / "site_calibration")
    args = ap.parse_args()
    taus = {"before": thresholds(REPO / "artifacts" / "models_v1"), "after": thresholds(args.site_model_dir)}

    enforce = load_jsonl(args.run / "L2" / "enforce_telemetry.jsonl")
    dropped = {d["initiator_port"] - 28000: d["checkpoint_n"] for d in enforce if d.get("verdict_written") == "DROP"}
    client = json.loads((args.run / "L2" / "enforce_client.json").read_text(encoding="utf-8"))
    unfinished = {f["idx"] for f in client["flows"] if not f["completed"]}

    groups = {"L1_rep3_benign": {}}
    for (ip, port, ts), scores in flow_scores(load_jsonl(args.run / "L1" / "rep3_telemetry.jsonl")).items():
        if ip != ATTACKER_IP:
            groups["L1_rep3_benign"][(port, ts)] = scores
    for rep, base in ((1, 20000), (2, 22000), (3, 24000)):
        groups[f"L2_rep{rep}_replay"] = attacker_flows(args.run / "L2" / f"rep{rep}_telemetry.jsonl", base)
    for path in sorted((args.run / "L3").glob("rep*_telemetry.jsonl")):
        flows = flow_scores(load_jsonl(path))
        groups["L3_" + path.name.removesuffix("_telemetry.jsonl")] = {k: v for k, v in flows.items() if k[0] == ATTACKER_IP}

    results = {}
    for name, flows in groups.items():
        results[name] = {"flows": len(flows)}
        for when, by_target in taus.items():
            for target, tau in by_target.items():
                results[name][f"{when} {target}"] = sum(flagged(s, tau) for s in flows.values())

    # score distributions: testbed benign against replayed flows that were dropped live (all C2, see enforce)
    replay = load_jsonl(args.run / "L2" / "rep2_telemetry.jsonl")
    benign = load_jsonl(args.run / "L1" / "rep3_telemetry.jsonl")
    medians = {}
    for k in (4, 8, 16):
        ben = [d["score"] for d in benign if "score" in d and d["checkpoint_n"] == k]
        c2 = [d["score"] for d in replay if "score" in d and d["checkpoint_n"] == k and d["initiator_port"] - 22000 in dropped]
        medians[str(k)] = {"testbed_benign": float(np.median(ben)), "replayed_c2": float(np.median(c2))}

    out = {
        "evidence": "EXPLORATORY, post-hoc; same models, logged scores re-thresholded, nothing rerun",
        "thresholds": taus,
        "flagged_flows": results,
        "median_score": medians,
        "enforce": {
            "flows": len(client["flows"]),
            "got_drop_verdict": len(dropped),
            "drop_at_checkpoint": {str(k): v for k, v in sorted(Counter(dropped.values()).items())},
            "unfinished": len(unfinished),
            "unfinished_with_drop_verdict": len(unfinished & set(dropped)),
            "finished_despite_drop_verdict": len(set(dropped) - unfinished),
        },
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    manifest = (args.site_model_dir / "manifest.json").read_text(encoding="utf-8")
    (args.out / "site_manifest.json").write_text(manifest, encoding="utf-8")
    print(json.dumps({"medians": medians, "enforce": out["enforce"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
