#!/usr/bin/env python3
"""audit/check_paper_claims.py — Enforce <!-- E:... --> evidence tags on paper result sentences (Prompt 13 D1).

Checks every sentence in Results / Evaluation / Abstract sections of paper/main.md (or target file)
that contains a numeric result (decimal/percentage/AUROC/F1/FPR/TPR/latency) carries an explicit
evidence-class comment tag:
    <!-- E:REAL -->, <!-- E:UNIT -->, <!-- E:SMOKE -->, <!-- E:VM -->, <!-- E:ESTIMATE -->,
    or <!-- E:PENDING:<id> -->.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
VALID_TAG_RE = re.compile(r"<!--\s*E:(?:REAL|UNIT|SMOKE|VM|ESTIMATE|PENDING:[A-Za-z0-9_\-]+)\s*-->")
METRIC_NUM_RE = re.compile(
    r"(?:AUROC|AUPRC|TPR|FPR|F1|precision|recall|balanced\s+accuracy|latency|throughput)\s*(?:=|of|is|:|at)?\s*[`*]?\d+(?:\.\d+)?",
    re.I,
)


def check_paper_claims(md_path: Path) -> list[str]:
    if not md_path.exists():
        return [f"Missing paper file: {md_path}"]
    errors: list[str] = []
    in_checked_section = False
    in_code = False
    for idx, raw in enumerate(md_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        line = raw.strip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        if line.startswith("#"):
            hdr = line.lstrip("#").strip().lower()
            in_checked_section = any(k in hdr for k in ("abstract", "result", "evaluation", "experiment", "track a", "track b"))
            continue
        if not in_checked_section or not line or line.startswith("|") or line.startswith(">") or line.startswith("!"):
            continue
        if METRIC_NUM_RE.search(line) and not VALID_TAG_RE.search(line):
            errors.append(f"{md_path.name}:{idx}: untagged metric sentence -> {line[:110]}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Enforce <!-- E:... --> evidence tags in paper markdown")
    parser.add_argument("paper_md", nargs="?", default=str(REPO_ROOT / "paper" / "main.md"))
    args = parser.parse_args()
    errs = check_paper_claims(Path(args.paper_md))
    if errs:
        print(f"PAPER CLAIMS CHECK FAILED ({len(errs)} untagged line(s)):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"PAPER CLAIMS CHECK PASS: {args.paper_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
