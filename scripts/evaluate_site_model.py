#!/usr/bin/env python3
"""False alarms and detection of several detectors on captured engine events. Rules: docs/PREREG_SITE_TRAINING.md.

Each --arm is NAME=MODEL_DIR. With --train and --calib, simple baselines are fitted on the same captures.
Groups: --benign (files with no attack), --attacks (folders of attack runs), --replay (EVENTS=BASE_PORT).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import IsolationForest
from sklearn.metrics import roc_auc_score
from sklearn.svm import OneClassSVM

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "scripts"))

from train_site_model import TARGETS, threshold  # noqa: E402

from ips.engine.qualification import model_fingerprint  # noqa: E402
from ips.eval.live_detection import ATTACKER_IP, rate  # noqa: E402
from ips.eval.site import CHECKPOINTS, read_flows, score_each, stack  # noqa: E402
from ips.models.evt import allocate_checkpoint_alpha_budget  # noqa: E402
from traffic.replay_flows import load_profiles  # noqa: E402

FPR_MAX, RECALL_MIN, MIN_FAMILY_FLOWS = 0.05, 0.80, 20


def model_arm(model_dir: Path) -> dict:
    """{checkpoint: (score function, {target: threshold})} for a model directory."""
    manifest = json.loads((model_dir / "manifest.json").read_text(encoding="utf-8"))
    arm = {}
    for k in CHECKPOINTS:
        info = manifest["checkpoint_models"][str(k)]
        path = str(model_dir / info["onnx_int8_file"])
        arm[k] = (lambda x, p=path: score_each(p, x), {t: float(info["tau_equal_" + t]) for t in TARGETS})
    return arm


def baseline_arms(train: list, calib: list, seed: int, allow_evt: bool) -> dict[str, dict]:
    arms: dict[str, dict] = {"isolation_forest": {}, "one_class_svm": {}, "mahalanobis": {}}
    for k in CHECKPOINTS:
        x, x_cal = stack(train, k).astype(np.float64), stack(calib, k).astype(np.float64)
        forest = IsolationForest(n_estimators=200, random_state=seed).fit(x)
        svm = OneClassSVM(nu=0.01, gamma="scale").fit(x)
        cov = LedoitWolf().fit(x)
        scorers = {
            "isolation_forest": lambda v, m=forest: -m.score_samples(v.astype(np.float64)),
            "one_class_svm": lambda v, m=svm: -m.decision_function(v.astype(np.float64)),
            "mahalanobis": lambda v, m=cov: m.mahalanobis(v.astype(np.float64)),
        }
        for name, fn in scorers.items():
            cal = fn(x_cal)
            alphas = {t: allocate_checkpoint_alpha_budget(a, list(CHECKPOINTS), scheme="equal")[k] for t, a in TARGETS.items()}
            arms[name][k] = (fn, {t: threshold(cal, alphas[t], allow_evt)[0] for t in TARGETS})
    return arms


def flagged_keys(arm: dict, flows: dict, target: str, cache: dict) -> set:
    """Flows whose score exceeds the threshold at any checkpoint they reached."""
    hits = set()
    for k in CHECKPOINTS:
        keys = [key for key, f in flows.items() if k in f]
        if not keys:
            continue
        if k not in cache:
            cache[k] = np.asarray(arm[k][0](np.stack([flows[key][k] for key in keys])))
        hits.update(key for key, s in zip(keys, cache[k]) if s > arm[k][1][target])
    return hits


def separation(arm: dict, benign: dict, attacks: dict[str, dict]) -> dict:
    """AUROC per checkpoint and attack family against the held-out benign flows. Needs no threshold."""
    out: dict = {}
    for k in CHECKPOINTS:
        normal = arm[k][0](stack(list(benign.values()), k))
        for family, flows in attacks.items():
            x = stack(list(flows.values()), k)
            if len(x):
                scores = np.r_[normal, arm[k][0](x)]
                labels = np.r_[np.zeros(len(normal)), np.ones(len(x))]
                out.setdefault(str(k), {})[family] = {"flows": len(x), "auroc": float(roc_auc_score(labels, scores))}
    return out


def meets_criterion(groups: dict) -> bool:
    """False alarms on the site's own benign traffic and recall of every attack family large enough to judge."""
    recall = [v["rate"] for g, v in groups.items() if g.startswith("attack_") and v["total"] >= MIN_FAMILY_FLOWS]
    return bool(recall) and groups["benign_test"]["rate"] <= FPR_MAX and min(recall) >= RECALL_MIN


def evaluate(arms: dict, benign: dict, attacks: dict[str, dict], replays: dict[str, tuple], labels: dict[int, int]) -> dict:
    out: dict = {}
    for name, arm in arms.items():
        res: dict = {t: {} for t in TARGETS}
        groups = [("benign_test", benign)] + [(f"attack_{n}", f) for n, f in attacks.items()]
        for group, flows in groups:
            cache: dict = {}
            for target in TARGETS:
                res[target][group] = rate(len(flagged_keys(arm, flows, target, cache)), len(flows))
        for group, (flows, base) in replays.items():
            cache = {}
            for target in TARGETS:
                hit = {int(key[2]) - base for key in flagged_keys(arm, flows, target, cache)}
                for label, cls in (("c2", 1), ("benign", 0)):
                    ids = {i for i, c in labels.items() if c == cls}
                    res[target][f"replay_{group}_{label}"] = rate(len(hit & ids), len(ids))
        for target in TARGETS:
            res[target]["meets_criterion"] = meets_criterion(res[target])
        res["auroc"] = separation(arm, benign, attacks)
        out[name] = res
    return out


def pairs(values: list[str]) -> list[tuple[str, str]]:
    return [tuple(v.split("=", 1)) for v in values]  # type: ignore[misc]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arm", action="append", default=[], metavar="NAME=MODEL_DIR")
    ap.add_argument("--train", nargs="+", type=Path)
    ap.add_argument("--calib", nargs="+", type=Path)
    ap.add_argument("--benign", nargs="+", type=Path, required=True)
    ap.add_argument("--attacks", nargs="*", type=Path, default=[], help="folders holding *_events.jsonl of attack runs")
    ap.add_argument("--replay", action="append", default=[], metavar="EVENTS=BASE_PORT")
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--allow-evt", action="store_true", help="pilot only")
    ap.add_argument("--evidence", default="EXPLORATORY")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    arms = {name: model_arm(Path(path)) for name, path in pairs(args.arm)}
    if args.train and args.calib:
        train = list(read_flows(args.train, exclude_ip=ATTACKER_IP).values())
        calib = list(read_flows(args.calib, exclude_ip=ATTACKER_IP).values())
        arms.update(baseline_arms(train, calib, args.seed, args.allow_evt))
    benign = read_flows(args.benign, exclude_ip=ATTACKER_IP)
    attacks: dict[str, dict] = {}
    for folder in args.attacks:
        for path in sorted(folder.glob("*_events.jsonl")):
            family = path.name.removesuffix("_events.jsonl").split("_", 1)[1]
            flows = read_flows([path], initiator_ip=ATTACKER_IP)
            attacks.setdefault(family, {}).update({(path.name, *key[1:]): f for key, f in flows.items()})
    replays = {}
    for n, (path, base) in enumerate(pairs(args.replay), 1):
        replays[f"rep{n}"] = (read_flows([Path(path)], initiator_ip=ATTACKER_IP), int(base))
    labels = {p["idx"]: p["is_attack"] for p in load_profiles(args.profiles)} if replays else {}

    result = {"evidence": args.evidence, "criterion": {"benign_fpr_max": FPR_MAX, "attack_recall_min": RECALL_MIN, "min_family_flows": MIN_FAMILY_FLOWS},
              "extrapolated_thresholds": args.allow_evt,
              "model_fingerprints": {name: model_fingerprint(path) for name, path in pairs(args.arm)},
              "arms": evaluate(arms, benign, attacks, replays, labels)}  # fmt: skip
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for name, res in result["arms"].items():
        for target in TARGETS:
            cells = " ".join(
                f"{g}={v['hits']}/{v['total']}"
                for g, v in res[target].items()
                if g != "meets_criterion" and "rep2" not in g and "rep3" not in g
            )
            print(f"{name:18s} {target} {cells} pass={res[target]['meets_criterion']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
