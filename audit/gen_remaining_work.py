#!/usr/bin/env python3
"""audit/gen_remaining_work.py — Generate docs/REMAINING_WORK.md from docs/rtm.csv (Prompt 13 A3)."""

from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from audit.check_rtm import DEFAULT_CSV, load_rtm

OUT_MD = REPO_ROOT / "docs" / "REMAINING_WORK.md"
PRIORITY_ORDER = {"P0": 0, "P1": 1, "P2": 2}
OWNER_ORDER = ["ANTIGRAVITY", "USER-VM", "GUIDE", "USER-INPUT"]


def _estimate_effort(row: dict[str, str]) -> str:
    rid = row["ID"]
    action = row["Closing_action"].lower()
    if any(
        k in action for k in ("run_all_experiments", "projectreport", "complete d1", "loao", "cic-ids2018", "ctu-13", "b2, b5", "b2, b3")
    ):
        return "L"
    if any(k in action for k in ("implement", "build", "add", "profile", "re-run", "ingest", "create")):
        return "M"
    if rid.startswith("TITLE-"):
        return "S"
    return "S"


def generate_remaining_work(csv_path: Path = DEFAULT_CSV, out_path: Path = OUT_MD) -> int:
    _, rows = load_rtm(csv_path)
    open_rows = [r for r in rows if r["Verdict"] != "DONE"]
    open_rows.sort(
        key=lambda r: (PRIORITY_ORDER.get(r["Priority"], 9), OWNER_ORDER.index(r["Owner"]) if r["Owner"] in OWNER_ORDER else 9, r["ID"])
    )

    by_owner: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in open_rows:
        by_owner[r["Owner"]].append(r)

    lines = [
        "# Remaining Work Register (`docs/REMAINING_WORK.md`)",
        "",
        "> **Auto-generated from `docs/rtm.csv` via `python audit/gen_remaining_work.py`.**",
        f"> **Open items (non-DONE):** `{len(open_rows)}` / `{len(rows)}` total RTM rows.",
        "",
        "## Summary by Owner & Priority",
        "",
        "| Owner | P0 | P1 | P2 | Total Open |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for owner in OWNER_ORDER:
        items = by_owner.get(owner, [])
        p0 = sum(1 for i in items if i["Priority"] == "P0")
        p1 = sum(1 for i in items if i["Priority"] == "P1")
        p2 = sum(1 for i in items if i["Priority"] == "P2")
        lines.append(f"| `{owner}` | {p0} | {p1} | {p2} | **{len(items)}** |")

    for owner in OWNER_ORDER:
        items = by_owner.get(owner, [])
        if not items:
            continue
        lines.extend(
            [
                "",
                f"## Owner: `{owner}` ({len(items)} items)",
                "",
                "| Priority | Effort | ID | Verdict | Evidence | Gap | Exact Closing Action / Command |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for r in items:
            gap = r["Gap"].replace("|", "\\|")
            act = r["Closing_action"].replace("|", "\\|")
            lines.append(
                f"| `{r['Priority']}` | `{_estimate_effort(r)}` | `{r['ID']}` | `{r['Verdict']}` | `{r['Evidence_class']}` | {gap} | {act} |"
            )

    lines.append("")
    out_path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return len(open_rows)


if __name__ == "__main__":
    n = generate_remaining_work()
    print(f"Generated {OUT_MD} ({n} open RTM items)")
