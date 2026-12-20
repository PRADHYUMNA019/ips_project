#!/usr/bin/env python3
"""audit/check_rtm.py — Validate and render the Requirements Traceability Matrix (RTM).

Checks docs/rtm.csv against Prompt 13 A2 schema rules:
- Exact required columns.
- Non-empty ID (unique), Source, Commitment, Evidence class, Verdict, Closing action, Owner, Priority.
- Valid enums for Evidence class, Verdict, Owner, Priority.
- A row marked DONE must cite an existing repo path (or verified real evidence file) and evidence != NONE.
- A row marked SUPERSEDED-BY-DESIGN must state a non-empty justification in Gap.
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CSV = REPO_ROOT / "docs" / "rtm.csv"
DEFAULT_MD = REPO_ROOT / "docs" / "RTM.md"

REQUIRED_COLUMNS = [
    "ID",
    "Source",
    "Commitment",
    "Implemented_where",
    "Evidence_class",
    "Verdict",
    "Gap",
    "Closing_action",
    "Owner",
    "Priority",
]

VALID_EVIDENCE = {"NONE", "SMOKE", "UNIT", "REAL-offline", "USER-VM", "NEEDS-LINUX"}
VALID_VERDICTS = {"DONE", "PARTIAL", "MISSING", "SUPERSEDED-BY-DESIGN"}
VALID_OWNERS = {"ANTIGRAVITY", "USER-VM", "GUIDE", "USER-INPUT"}
VALID_PRIORITIES = {"P0", "P1", "P2"}


def load_rtm(csv_path: Path = DEFAULT_CSV) -> tuple[list[str], list[dict[str, str]]]:
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = [{k: (v or "").strip() for k, v in row.items()} for row in reader]
    return fieldnames, rows


def validate_rtm(csv_path: Path = DEFAULT_CSV, check_paths: bool = True) -> list[str]:
    errors: list[str] = []
    if not csv_path.exists():
        return [f"RTM CSV missing: {csv_path}"]

    fieldnames, rows = load_rtm(csv_path)
    if fieldnames != REQUIRED_COLUMNS:
        errors.append(f"Column mismatch: expected {REQUIRED_COLUMNS}, got {fieldnames}")
        return errors

    if not rows:
        errors.append("RTM CSV contains zero rows.")
        return errors

    seen_ids: set[str] = set()
    for idx, row in enumerate(rows, start=2):
        rid = row["ID"]
        if not rid:
            errors.append(f"Row {idx}: missing ID")
            continue
        if rid in seen_ids:
            errors.append(f"Row {idx} ({rid}): duplicate ID")
        seen_ids.add(rid)

        for col in ("Source", "Commitment", "Closing_action", "Owner", "Priority", "Evidence_class", "Verdict"):
            if not row[col]:
                errors.append(f"{rid}: empty required field '{col}'")

        if row["Owner"] and row["Owner"] not in VALID_OWNERS:
            errors.append(f"{rid}: invalid Owner '{row['Owner']}' (allowed: {sorted(VALID_OWNERS)})")
        if row["Priority"] and row["Priority"] not in VALID_PRIORITIES:
            errors.append(f"{rid}: invalid Priority '{row['Priority']}' (allowed: {sorted(VALID_PRIORITIES)})")
        if row["Evidence_class"] and row["Evidence_class"] not in VALID_EVIDENCE:
            errors.append(f"{rid}: invalid Evidence_class '{row['Evidence_class']}' (allowed: {sorted(VALID_EVIDENCE)})")
        if row["Verdict"] and row["Verdict"] not in VALID_VERDICTS:
            errors.append(f"{rid}: invalid Verdict '{row['Verdict']}' (allowed: {sorted(VALID_VERDICTS)})")

        if row["Verdict"] == "DONE":
            if row["Evidence_class"] in {"NONE", "NEEDS-LINUX"}:
                errors.append(f"{rid}: DONE row cannot have Evidence_class='{row['Evidence_class']}'")
            if not row["Implemented_where"] or row["Implemented_where"].upper() == "NONE":
                errors.append(f"{rid}: DONE row must specify Implemented_where")
            elif check_paths:
                first_tok = row["Implemented_where"].split(";")[0].split(",")[0].strip()
                path_part = first_tok.split(":")[0].strip("` ")
                if path_part and not (REPO_ROOT / path_part).exists():
                    errors.append(f"{rid}: DONE path does not exist: '{path_part}'")

        if row["Verdict"] == "SUPERSEDED-BY-DESIGN" and not row["Gap"]:
            errors.append(f"{rid}: SUPERSEDED-BY-DESIGN requires justification in Gap column")

    return errors


def render_rtm_md(csv_path: Path = DEFAULT_CSV, md_path: Path = DEFAULT_MD) -> None:
    _, rows = load_rtm(csv_path)
    verdict_counts = Counter(r["Verdict"] for r in rows)
    ev_counts = Counter(r["Evidence_class"] for r in rows)
    owner_counts = Counter(r["Owner"] for r in rows)

    lines = [
        "# Requirements Traceability Matrix (`docs/RTM.md`)",
        "",
        "> **Auto-rendered from `docs/rtm.csv` via `python audit/check_rtm.py --render-md`.**",
        "> **Source note:** `docs/source_documents/` is absent (`TODO_USER`); synopsis and Review-1 commitments come from the Prompt 13 §0.2 transcription until originals are uploaded.",
        "",
        "## Summary Counts",
        "",
        f"- **Total rows:** `{len(rows)}`",
        f"- **By Verdict:** `DONE={verdict_counts['DONE']}`, `PARTIAL={verdict_counts['PARTIAL']}`, "
        f"`MISSING={verdict_counts['MISSING']}`, `SUPERSEDED-BY-DESIGN={verdict_counts['SUPERSEDED-BY-DESIGN']}`",
        "- **By Evidence Class:** "
        + ", ".join(f"`{k}={ev_counts[k]}`" for k in sorted(VALID_EVIDENCE) if ev_counts[k]),
        "- **By Owner:** " + ", ".join(f"`{k}={owner_counts[k]}`" for k in sorted(VALID_OWNERS) if owner_counts[k]),
        "",
        "## Matrix",
        "",
        "| ID | Source | Commitment | Implemented where | Evidence class | Verdict | Gap | Closing action | Owner | Priority |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        vals = [r[c].replace("|", "\\|").replace("\n", " ") for c in REQUIRED_COLUMNS]
        lines.append("| " + " | ".join(vals) + " |")
    lines.append("")
    md_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate and optionally render docs/rtm.csv -> docs/RTM.md")
    parser.add_argument("--csv", default=str(DEFAULT_CSV), help="Path to rtm.csv")
    parser.add_argument("--md", default=str(DEFAULT_MD), help="Path to RTM.md")
    parser.add_argument("--render-md", action="store_true", help="Render docs/RTM.md from docs/rtm.csv")
    parser.add_argument("--no-path-check", action="store_true", help="Skip filesystem path checks")
    args = parser.parse_args()

    csv_path = Path(args.csv)
    errors = validate_rtm(csv_path, check_paths=not args.no_path_check)
    if errors:
        print(f"RTM CHECK FAILED ({len(errors)} error(s)):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    _, rows = load_rtm(csv_path)
    counts = Counter(r["Verdict"] for r in rows)
    print(
        f"RTM CHECK PASS: {len(rows)} rows | DONE={counts['DONE']} PARTIAL={counts['PARTIAL']} "
        f"MISSING={counts['MISSING']} SUPERSEDED-BY-DESIGN={counts['SUPERSEDED-BY-DESIGN']}"
    )
    if args.render_md:
        render_rtm_md(csv_path, Path(args.md))
        print(f"Rendered {args.md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
