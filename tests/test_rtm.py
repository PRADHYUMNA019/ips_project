"""Unit tests for audit/check_rtm.py (Prompt 13 A2)."""

from __future__ import annotations

import csv
from pathlib import Path

from audit.check_rtm import DEFAULT_CSV, REQUIRED_COLUMNS, validate_rtm


def _write_csv(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=REQUIRED_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow(r)


def test_repo_rtm_valid() -> None:
    if not DEFAULT_CSV.exists():
        return
    errors = validate_rtm(DEFAULT_CSV)
    assert errors == [], f"docs/rtm.csv failed validation: {errors}"


def test_rtm_rejects_missing_owner_and_closing_action(tmp_path: Path) -> None:
    bad_csv = tmp_path / "rtm_bad.csv"
    _write_csv(
        bad_csv,
        [
            {
                "ID": "R1",
                "Source": "Synopsis O1",
                "Commitment": "Metadata only",
                "Implemented_where": "ips/features.py:1",
                "Evidence_class": "UNIT",
                "Verdict": "PARTIAL",
                "Gap": "None",
                "Closing_action": "",
                "Owner": "",
                "Priority": "P0",
            }
        ],
    )
    errors = validate_rtm(bad_csv, check_paths=False)
    assert any("Closing_action" in e for e in errors)
    assert any("Owner" in e for e in errors)


def test_rtm_rejects_done_without_evidence_or_missing_path(tmp_path: Path) -> None:
    bad_csv = tmp_path / "rtm_done_bad.csv"
    _write_csv(
        bad_csv,
        [
            {
                "ID": "R2",
                "Source": "Spec",
                "Commitment": "Live XDP",
                "Implemented_where": "nonexistent/file.py:1",
                "Evidence_class": "NEEDS-LINUX",
                "Verdict": "DONE",
                "Gap": "",
                "Closing_action": "Run on VM",
                "Owner": "USER-VM",
                "Priority": "P0",
            }
        ],
    )
    errors = validate_rtm(bad_csv, check_paths=True)
    assert any("Evidence_class" in e for e in errors)
    assert any("does not exist" in e for e in errors)


def test_rtm_rejects_superseded_without_justification(tmp_path: Path) -> None:
    bad_csv = tmp_path / "rtm_sup_bad.csv"
    _write_csv(
        bad_csv,
        [
            {
                "ID": "R3",
                "Source": "Synopsis",
                "Commitment": "TFLite",
                "Implemented_where": "N/A",
                "Evidence_class": "NONE",
                "Verdict": "SUPERSEDED-BY-DESIGN",
                "Gap": "",
                "Closing_action": "Document in scope memo",
                "Owner": "GUIDE",
                "Priority": "P1",
            }
        ],
    )
    errors = validate_rtm(bad_csv, check_paths=False)
    assert any("justification" in e for e in errors)
