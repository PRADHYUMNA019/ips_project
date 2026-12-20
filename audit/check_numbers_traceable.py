#!/usr/bin/env python3
"""audit/check_numbers_traceable.py — Verify every decimal/percentage cited inside tagged E:REAL lines exists in evidence files (Prompt 13 D1)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_DIRS = (
    REPO_ROOT / "demo" / "evidence" / "real",
    REPO_ROOT / "demo" / "evidence" / "track_b",
)
REAL_TAG_RE = re.compile(r"<!--\s*E:REAL\s*-->")
DECIMAL_RE = re.compile(r"\b\d+\.\d{2,}\b")


def collect_evidence_numbers(dirs: tuple[Path, ...] = EVIDENCE_DIRS) -> set[float]:
    vals: set[float] = set()
    for d in dirs:
        if not d.exists():
            continue
        for p in d.rglob("*"):
            if not p.is_file() or p.suffix not in {".csv", ".json", ".txt"}:
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            for m in DECIMAL_RE.findall(txt):
                try:
                    v = float(m)
                    vals.add(round(v, 4))
                    vals.add(round(v, 3))
                    vals.add(round(v, 2))
                    vals.add(round(v * 100.0, 2))
                    vals.add(round(v * 100.0, 1))
                    if 0.0 <= v <= 1.0:
                        vals.add(round((1.0 - v) * 100.0, 2))
                        vals.add(round((1.0 - v) * 100.0, 1))
                except ValueError:
                    pass
    return vals


def check_numbers_traceable(md_path: Path, evidence_dirs: tuple[Path, ...] = EVIDENCE_DIRS) -> list[str]:
    if not md_path.exists():
        return [f"Missing paper file: {md_path}"]
    known = collect_evidence_numbers(evidence_dirs)
    # Also allow explicit literal JSON keys from demo/evidence/real/*.json if formatted differently
    res_json = REPO_ROOT / "paper" / "results_linux.json"
    if res_json.exists():
        data = json.loads(res_json.read_text(encoding="utf-8"))
        for m in DECIMAL_RE.findall(json.dumps(data)):
            vals = float(m)
            known.update({round(vals, 4), round(vals, 3), round(vals, 2)})

    errors: list[str] = []
    for idx, raw in enumerate(md_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if not REAL_TAG_RE.search(raw):
            continue
        for tok in DECIMAL_RE.findall(raw):
            v = float(tok)
            if v in {1.2, 1.3, 1.30, 1.20, 2.0, 4.0, 2026.0}:
                continue
            if not any(abs(v - k) <= 0.011 for k in known if abs(k - v) <= 0.02):
                errors.append(f"{md_path.name}:{idx}: untraceable number {tok!r} in E:REAL line -> {raw.strip()[:100]}")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify E:REAL numbers in paper trace to evidence CSV/JSON files")
    parser.add_argument("paper_md", nargs="?", default=str(REPO_ROOT / "paper" / "main.md"))
    args = parser.parse_args()
    errs = check_numbers_traceable(Path(args.paper_md))
    if errs:
        print(f"NUMBERS TRACEABILITY CHECK FAILED ({len(errs)} untraceable number(s)):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"NUMBERS TRACEABILITY CHECK PASS: {args.paper_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
