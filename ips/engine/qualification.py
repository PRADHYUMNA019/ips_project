"""Gate for enforce mode: a model may block only after it has passed a test at this site.

Without a passing qualification file for exactly these models, the engine scores and alerts but does not block.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

FPR_MAX, RECALL_MIN = 0.05, 0.80
MIN_BENIGN_FLOWS, MIN_FAMILY_FLOWS = 500, 20
PRIMARY_TARGET = "1e3"


def model_fingerprint(model_dir: str | Path) -> str:
    """One hash over the manifest (which holds the thresholds) and the INT8 models."""
    model_dir = Path(model_dir)
    digest = hashlib.sha256((model_dir / "manifest.json").read_bytes())
    for path in sorted(model_dir.glob("*int8.onnx")):
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def judge(groups: dict) -> tuple[bool, list[str]]:
    """Pass or fail for one arm's results at the primary target, with every reason for failing."""
    reasons = []
    benign = groups.get("benign_test")
    if not benign or benign["total"] < MIN_BENIGN_FLOWS:
        reasons.append(f"fewer than {MIN_BENIGN_FLOWS} benign test flows")
    elif benign["rate"] > FPR_MAX:
        reasons.append(f"benign false alarms {benign['rate']:.3f} above {FPR_MAX}")
    families = {g: v for g, v in groups.items() if g.startswith("attack_") and v["total"] >= MIN_FAMILY_FLOWS}
    if not families:
        reasons.append(f"no attack family with {MIN_FAMILY_FLOWS} or more flows")
    reasons += [f"{g} recall {v['rate']:.3f} below {RECALL_MIN}" for g, v in sorted(families.items()) if v["rate"] < RECALL_MIN]
    return not reasons, reasons


def check(path: str | Path, model_dir: str | Path) -> tuple[bool, str]:
    """May the engine enforce with the models in model_dir? Any problem with the file means no."""
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        if record["model_fingerprint"] != model_fingerprint(model_dir):
            return False, "the qualification was made for different models or thresholds"
        passed, reasons = judge(record["results"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return False, f"unreadable qualification file: {type(exc).__name__}"
    return passed, "qualified" if passed else "; ".join(reasons)
