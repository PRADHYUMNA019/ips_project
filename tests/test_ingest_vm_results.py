"""Unit tests for scripts/ingest_vm_results.py (Prompt 13 C6, SYNTHETIC SMOKE fixture)."""

from __future__ import annotations

from pathlib import Path

from scripts.ingest_vm_results import ingest, parse_vm_output

FIXTURE_RUN1 = """\
# SYNTHETIC SMOKE FIXTURE — NOT A REAL VM RUN
Date: 2026-12-21
Git Commit: abc1234deadbeef
Kernel / Host: Linux 7.0.0-38-generic x86_64
| Stage | Class | Status | Time | Summary |
| --- | --- | --- | --- | --- |
| S4 | `KERNEL-LIVE` | **PASS** | 12s | attach ok |
| S6e | `KERNEL-LIVE` | **PASS** | 14s | drop 2->3 |
| S6c | `KERNEL-LIVE` | **PASS** | 25s | no storm |
| S6 | `KERNEL-LIVE` | **PASS** | 30s | sizes=100% dirs=100% p50=12.3 us p95=180.4 us p99=340.2 us max_vec_diff=0.021 |
"""

FIXTURE_RUN2 = """\
# SYNTHETIC SMOKE FIXTURE RUN 2 — NOT A REAL VM RUN
Date: 2026-12-22
Git Commit: def5678cafebabe
Kernel / Host: Linux 7.0.0-38-generic x86_64
| S6 | `KERNEL-LIVE` | **FAIL** | 31s | sizes=100% dirs=100% p50=14.1 us p95=880.0 us p99=1200.0 us max_vec_diff=0.14 |
"""


def test_parse_and_append_without_overwrite(tmp_path: Path) -> None:
    f1 = tmp_path / "vm_after_pull_1.txt"
    f2 = tmp_path / "vm_after_pull_2.txt"
    ev = tmp_path / "LINUX_EVIDENCE.md"
    runs = tmp_path / "VM_RUNS.md"
    comp = tmp_path / "COMPLETION_STATUS.md"
    f1.write_text(FIXTURE_RUN1, encoding="utf-8")
    f2.write_text(FIXTURE_RUN2, encoding="utf-8")
    ev.write_text("# Evidence\n", encoding="utf-8")
    comp.write_text("# Completion\n", encoding="utf-8")

    p1 = parse_vm_output(FIXTURE_RUN1)
    assert p1["git_sha"] == "abc1234deadb"
    assert len(p1["stages"]) == 4
    assert p1["equiv"]["iat_p95_us"] == "180.4"
    assert p1["equiv"]["max_vec_diff"] == "0.021"

    ingest(f1, evidence_md=ev, runs_md=runs, completion_md=comp)
    ingest(f2, evidence_md=ev, runs_md=runs, completion_md=comp)

    runs_txt = runs.read_text(encoding="utf-8")
    ev_txt = ev.read_text(encoding="utf-8")
    comp_txt = comp.read_text(encoding="utf-8")
    # Both earlier and later runs must be preserved (append-only)
    assert "abc1234deadb" in runs_txt and "def5678cafeb" in runs_txt
    assert "2026-12-21" in ev_txt and "2026-12-22" in ev_txt
    assert "USER-REPORTED-VM" in ev_txt
    assert "abc1234deadb" in comp_txt and "def5678cafeb" in comp_txt
