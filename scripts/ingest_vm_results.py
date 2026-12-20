#!/usr/bin/env python3
"""scripts/ingest_vm_results.py — One-command ingestion of user VM output (Prompt 13 C6).

Parses `vm_after_pull_*.txt` (and optional `results/verify/REPORT.md`), then:
1. Appends a timestamped run block to `docs/VM_RUNS.md` (NEVER overwrites prior runs).
2. Appends parsed `USER-REPORTED-VM` stage rows to `docs/LINUX_EVIDENCE.md` (never deleting prior rows).
3. Updates kernel/equivalence status notes in `docs/COMPLETION_STATUS.md` when `--update-completion` is set.

Usage:
    python scripts/ingest_vm_results.py docs/VM_RESULTS_INBOX/vm_after_pull_20261221.txt [REPORT.md]
"""

from __future__ import annotations

import argparse
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
LINUX_EVIDENCE_MD = REPO_ROOT / "docs" / "LINUX_EVIDENCE.md"
VM_RUNS_MD = REPO_ROOT / "docs" / "VM_RUNS.md"
COMPLETION_MD = REPO_ROOT / "docs" / "COMPLETION_STATUS.md"


def parse_vm_output(vm_txt: str, report_txt: str = "") -> dict[str, Any]:
    """Extract git SHA, date, kernel, stage table rows, and S6 equivalence metrics."""
    sha_m = re.search(r"(?:Git Commit|HEAD|commit)[:\s`]+([0-9a-f]{7,40})", vm_txt + "\n" + report_txt, re.I)
    date_m = re.search(r"(20\d{2}-\d{2}-\d{2})", vm_txt + "\n" + report_txt)
    kern_m = re.search(r"(Linux\s+\S+\s+[0-9][^\s\n]+)", vm_txt + "\n" + report_txt)

    stages: list[dict[str, str]] = []
    seen_stages: set[str] = set()
    # Parse Markdown table rows from REPORT.md or vm_after_pull output
    for raw in (report_txt + "\n" + vm_txt).splitlines():
        if not raw.strip().startswith("|"):
            continue
        parts = [p.strip() for p in raw.strip().strip("|").split("|")]
        if len(parts) < 5:
            continue
        sid = parts[0].strip("` ")
        if not re.match(r"^S(?:0|1|2|3|4|5b?|6(?:b|c|d|e-model|e)?|7|8b?|9|10|11)$", sid):
            continue
        if sid in seen_stages:
            continue
        seen_stages.add(sid)
        stages.append(
            {
                "stage": sid,
                "class": parts[1].strip("` "),
                "status": parts[2].replace("*", "").strip(),
                "time": parts[3].strip(),
                "summary": parts[4].strip(),
            }
        )

    equiv: dict[str, str] = {}
    for key, pat in (
        ("sizes_pct", r"sizes[^0-9]{0,20}([0-9]+(?:\.[0-9]+)?\s*%)"),
        ("dirs_pct", r"dirs[^0-9]{0,20}([0-9]+(?:\.[0-9]+)?\s*%)"),
        ("iat_p50_us", r"p50[:=\s]+([0-9]+(?:\.[0-9]+)?)\s*(?:us|µs)"),
        ("iat_p95_us", r"p95[:=\s]+([0-9]+(?:\.[0-9]+)?)\s*(?:us|µs)"),
        ("iat_p99_us", r"p99[:=\s]+([0-9]+(?:\.[0-9]+)?)\s*(?:us|µs)"),
        ("max_vec_diff", r"(?:max[_ ]vec[_ ]diff|feature[- ]vector diff|diff)[:=\s]+([0-9]+(?:\.[0-9]+)?)"),
    ):
        m = re.search(pat, vm_txt + "\n" + report_txt, re.I)
        if m:
            equiv[key] = m.group(1).strip()

    return {
        "git_sha": sha_m.group(1)[:12] if sha_m else "unknown",
        "date": date_m.group(1) if date_m else datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "kernel": kern_m.group(1).strip() if kern_m else "unknown",
        "stages": stages,
        "equiv": equiv,
    }


def ingest(
    vm_log_path: Path,
    report_path: Path | None = None,
    evidence_md: Path = LINUX_EVIDENCE_MD,
    runs_md: Path = VM_RUNS_MD,
    completion_md: Path = COMPLETION_MD,
    update_completion: bool = True,
) -> dict[str, Any]:
    """Append parsed VM evidence without ever overwriting earlier runs."""
    vm_txt = vm_log_path.read_text(encoding="utf-8", errors="replace")
    rep_txt = report_path.read_text(encoding="utf-8", errors="replace") if (report_path and report_path.exists()) else ""
    parsed = parse_vm_output(vm_txt, rep_txt)
    ingested_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Append to docs/VM_RUNS.md (create header if missing; NEVER truncate!)
    if not runs_md.exists():
        runs_md.write_text(
            "# Historical User-Reported VM Runs (`docs/VM_RUNS.md`)\n\n"
            "> Append-only log managed by `scripts/ingest_vm_results.py`. Earlier runs are never overwritten.\n\n",
            encoding="utf-8",
            newline="\n",
        )
    run_block = [
        f"## Run `{parsed['date']}` (ingested `{ingested_utc}`, SHA `{parsed['git_sha']}`, source `{vm_log_path.name}`)",
        f"- **Label:** `USER-REPORTED-VM` | **Kernel:** `{parsed['kernel']}`",
        f"- **S6 Equivalence Parsed:** `{parsed['equiv'] or 'none found'}`",
        "",
        "| Stage | Class | Status | Time | Summary |",
        "| --- | --- | --- | --- | --- |",
    ]
    for st in parsed["stages"]:
        run_block.append(f"| `{st['stage']}` | `{st['class']}` | **{st['status']}** | {st['time']} | {st['summary']} |")
    run_block.append("")
    with runs_md.open("a", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(run_block) + "\n")

    # 2. Append new USER-REPORTED-VM rows section to docs/LINUX_EVIDENCE.md (preserving prior table)
    if evidence_md.exists():
        ev_lines = [
            "",
            f"### Ingested `USER-REPORTED-VM` Run — `{parsed['date']}` (`{parsed['git_sha']}`, `{vm_log_path.name}`)",
            "",
            "| Stage | Class | Result | Source | Date | Summary |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for st in parsed["stages"]:
            ev_lines.append(
                f"| `{st['stage']}` | `{st['class']}` | `{st['status']}` | `USER-REPORTED-VM` (`{parsed['git_sha']}`) | `{parsed['date']}` | {st['summary']} |"
            )
        if parsed["equiv"]:
            ev_lines.append("")
            ev_lines.append(f"- **S6 Equivalence Parsed:** `{parsed['equiv']}`")
        ev_lines.append("")
        with evidence_md.open("a", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(ev_lines) + "\n")

    # 3. Append non-destructive VM update note in docs/COMPLETION_STATUS.md
    if update_completion and completion_md.exists():
        s6_status = next((st["status"] for st in parsed["stages"] if st["stage"] == "S6"), "UNKNOWN")
        s6c_status = next((st["status"] for st in parsed["stages"] if st["stage"] == "S6c"), "UNKNOWN")
        note = (
            f"\n> **VM Ingestion Note (`{parsed['date']}`, `USER-REPORTED-VM`, SHA `{parsed['git_sha']}`)**: "
            f"Parsed `{len(parsed['stages'])}` stage(s) (`S6={s6_status}`, `S6c={s6c_status}`, equiv=`{parsed['equiv']}`); "
            "review and recalibrate rubric rows manually in `docs/COMPLETION_STATUS.md`.\n"
        )
        with completion_md.open("a", encoding="utf-8", newline="\n") as f:
            f.write(note)

    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description="Ingest user-reported VM output into LINUX_EVIDENCE.md and VM_RUNS.md")
    parser.add_argument("vm_output", help="Path to vm_after_pull_*.txt")
    parser.add_argument("report_md", nargs="?", default=None, help="Optional path to results/verify/REPORT.md")
    parser.add_argument("--no-completion-note", action="store_true")
    args = parser.parse_args()

    vm_path = Path(args.vm_output)
    if not vm_path.exists():
        raise FileNotFoundError(f"VM output file not found: {vm_path}")
    rep_path = Path(args.report_md) if args.report_md else None
    parsed = ingest(vm_path, rep_path, update_completion=not args.no_completion_note)
    print(f"[INGESTED] {len(parsed['stages'])} stages | date={parsed['date']} | sha={parsed['git_sha']} | equiv={parsed['equiv']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
