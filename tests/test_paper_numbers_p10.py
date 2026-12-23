#!/usr/bin/env python3
"""tests/test_paper_numbers_p10.py — Traceability & citation integrity tests for paper/ (Prompt 10 §6.2 & §6.4)."""

from __future__ import annotations

import csv
import re
from pathlib import Path

from paper.fill_numbers import build_values_dict, render_template

REPO_ROOT = Path(__file__).resolve().parent.parent

# Explicit design/protocol/config constants allowed in paper/main.template.md (never empirical results!)
ALLOWED_TEMPLATE_NUMBERS = {
    # Section numbers, protocol versions, software/OS versions
    "1.2",
    "1.3",
    "1.2.0",
    "1.0",
    "2.1",
    "2.2",
    "2.3",
    "2.4",
    "2.5",
    "3.1",
    "5.1",
    "5.2",
    "5.3",
    "5.4",
    "7.1",
    "7.2",
    "8.1",
    "8.2",
    "8.3",
    "8.4",
    "8.5",
    "8.6",
    "4.0",
    "5.15",
    "24.04",
    "3.12.3",
    "2.15.0",
    "1.31.1",
    "1.6.1",
    "1.9.8",
    "0.26.1",
    # Hyperparameters, target FPR levels, feature scaling, and cgroup profile constants
    "0.0001",
    "0.0010",
    "0.0100",
    "0.0500",
    "0.00001",
    "0.004",
    "0.02",
    "0.08",
    "0.2",
    "0.3",
    "0.30",
    "0.35",
    "0.5",
    "0.55",
    "0.60",
    "0.90",
    "1.30",
    "1.5",
    "3.5",
    "7.0",
    # Fixed scenario/cgroup percentages (0% recall on 0-eligible horizon, jitter levels, cgroup CPU caps)
    "0%",
    "30%",
    "50%",
    "60%",
    "70%",
    "95%",
    "200%",
}


def find_untemplated_result_tokens(template_text: str) -> list[str]:
    """Return any decimal or percentage token in template_text outside ALLOWED_TEMPLATE_NUMBERS."""
    # Remove {{placeholder}} tokens, DOIs, URLs, version tags (v1.2.0), and IPv4 CIDR literals
    scrubbed = re.sub(r"\{\{[^}]+\}\}", " ", template_text)
    scrubbed = re.sub(r"https?://\S+", " ", scrubbed)
    scrubbed = re.sub(r"\b10\.\d{4,9}/\S+", " ", scrubbed)
    scrubbed = re.sub(r"\bv\d+(?:\.\d+)+\b", " ", scrubbed)
    scrubbed = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b", " ", scrubbed)

    tokens = re.findall(r"\b\d+(?:\.\d+)+%?|\b\d+%", scrubbed)
    violations = [t for t in tokens if t not in ALLOWED_TEMPLATE_NUMBERS]
    return violations


def test_paper_template_has_zero_hand_typed_result_numbers():
    """§6.2: paper/main.template.md must contain zero hand-typed empirical decimals/percentages."""
    tpl = (REPO_ROOT / "paper" / "main.template.md").read_text(encoding="utf-8")
    bad = find_untemplated_result_tokens(tpl)
    assert bad == [], f"Hand-typed result numbers found in paper/main.template.md (must use {{{{key}}}}): {bad}"

    # Negative self-test: injecting a hand-typed AUROC or percentage into the template MUST fail the detector
    mutated = tpl + "\nHand-typed result leak: AUROC was 0.9852 and recall was 94.97%.\n"
    detected = find_untemplated_result_tokens(mutated)
    assert "0.9852" in detected and "94.97%" in detected


def test_fill_numbers_resolves_all_keys_and_marks_prompt7_pending():
    """§6.2: fill_numbers.py populates every measured key and renders Prompt-7 keys as bold PENDING."""
    values = build_values_dict()
    tpl = (REPO_ROOT / "paper" / "main.template.md").read_text(encoding="utf-8")
    rendered = render_template(tpl, values, is_latex=False)

    assert re.findall(r"\{\{[^}]+\}\}", rendered) == []
    # P16: the live VM results were ingested, so the manuscript may have zero PENDING markers; the MECHANISM must still work.
    probe = render_template("x {{pending_inline_s_tput}} y", values, is_latex=False)
    assert "**[PENDING — Prompt 7:" in probe

    main_md = (REPO_ROOT / "paper" / "main.md").read_text(encoding="utf-8")
    assert main_md == rendered, "paper/main.md is out of sync with paper/fill_numbers.py"


def test_all_paper_citations_exist_and_are_verified_yes():
    """§6.4: Every [@citation] in paper/main.md must exist in references.bib and references_status.csv with verified=yes."""
    main_md = (REPO_ROOT / "paper" / "main.md").read_text(encoding="utf-8")
    bib_txt = (REPO_ROOT / "paper" / "references.bib").read_text(encoding="utf-8")
    bib_keys = set(re.findall(r"@\w+\{\s*([^,\s]+)\s*,", bib_txt))

    status_rows = {}
    with open(REPO_ROOT / "paper" / "references_status.csv", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            status_rows[row["citation_key"].strip()] = row

    assert len(status_rows) >= 30
    for k, r in status_rows.items():
        assert r["verified"].strip().lower() == "yes", f"Unverified reference in references_status.csv: {k}"
        assert r["identifier"].strip(), f"Missing DOI/URL identifier for {k}"
        assert k in bib_keys, f"{k} in references_status.csv missing from references.bib"

    cited_keys = set(re.findall(r"(?:^|[\[\s;])@([A-Za-z][A-Za-z0-9_]+)", main_md))
    assert len(cited_keys) >= 25
    missing_status = cited_keys - set(status_rows.keys())
    missing_bib = cited_keys - bib_keys
    assert not missing_status, f"Citations in paper/main.md missing from references_status.csv: {missing_status}"
    assert not missing_bib, f"Citations in paper/main.md missing from references.bib: {missing_bib}"
