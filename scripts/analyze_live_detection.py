#!/usr/bin/env python3
"""Write SUMMARY.md and summary.json for a scripts/run_live_detection.py output directory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ips.eval.live_detection import markdown, summarize  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_dir")
    ap.add_argument("--profiles", default=str(REPO / "results" / "replay" / "profiles.json"))
    ap.add_argument("--model-dir", default=None, help="default: the one recorded by the run, else artifacts/models_v1")
    args = ap.parse_args()
    run_dir = Path(args.run_dir)
    if not (run_dir / "manifest.json").is_file():
        print(f"ERROR: {run_dir}/manifest.json not found", file=sys.stderr)
        return 1
    manifest = run_dir / "manifest.json"
    recorded = json.loads(manifest.read_text(encoding="utf-8")).get("model_dir") if manifest.is_file() else None
    if recorded and not (Path(recorded) / "manifest.json").is_file():
        recorded = REPO / "artifacts" / Path(recorded).name  # the run was made in another clone
    model_dir = Path(args.model_dir or recorded or REPO / "artifacts" / "models_v1")
    result = summarize(run_dir, Path(args.profiles), model_dir)
    (run_dir / "summary.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    text = markdown(result)
    (run_dir / "SUMMARY.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
