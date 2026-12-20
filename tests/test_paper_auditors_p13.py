"""Unit tests for Prompt 13 D1 auditors: check_paper_claims & check_numbers_traceable."""

from __future__ import annotations

from pathlib import Path

from audit.check_numbers_traceable import check_numbers_traceable
from audit.check_paper_claims import check_paper_claims


def test_check_paper_claims_catches_untagged_and_accepts_tagged(tmp_path: Path) -> None:
    md = tmp_path / "draft.md"
    md.write_text(
        "## Results\n"
        "Autoencoder achieved AUROC = 0.9967 on TQH-C2 D.\n"
        "Autoencoder achieved AUROC = 0.9967 on TQH-C2 D. <!-- E:REAL -->\n"
        "Live drop latency is PENDING. <!-- E:PENDING:E4 -->\n",
        encoding="utf-8",
    )
    errs = check_paper_claims(md)
    assert len(errs) == 1
    assert "draft.md:2:" in errs[0]


def test_check_numbers_traceable_rejects_invented_number(tmp_path: Path) -> None:
    ev = tmp_path / "ev"
    ev.mkdir()
    (ev / "metrics.csv").write_text("metric,val\nauroc,0.9967\n", encoding="utf-8")

    md_bad = tmp_path / "bad.md"
    md_bad.write_text("AUROC reached 0.8765 on test. <!-- E:REAL -->\n", encoding="utf-8")
    errs_bad = check_numbers_traceable(md_bad, evidence_dirs=(ev,))
    assert len(errs_bad) == 1 and "0.8765" in errs_bad[0]

    md_ok = tmp_path / "ok.md"
    md_ok.write_text("AUROC reached 0.9967 on test. <!-- E:REAL -->\n", encoding="utf-8")
    assert check_numbers_traceable(md_ok, evidence_dirs=(ev,)) == []
