#!/usr/bin/env python3
"""report/build_project_report.py — Build report/ProjectReport.docx (Prompt 13 D2).

Includes:
- Explicitly marked Amrita School of Computing template placeholders (NO fabricated signatures/approvals).
- Abstract, Introduction, Literature Review (unique [1]..[N] keys fixing synopsis [1] reuse per docs/SYNOPSIS_FIXES.md).
- Problem & Objectives (O1-O5 mapped to docs/rtm.csv live status).
- Requirements, Design, Implementation, Testing & Verification (evidence-class tables).
- Track A & Track B Results (reads real CSVs if present; never fabricates numbers).
- Limitations & Threats to Validity, Conclusion & Future Work.
- Plan vs. Actual 15-Week Gantt chart PNG embedded.
- Verified References list & Appendices.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

import matplotlib
import numpy as np
import pandas as pd
from docx import Document
from docx.shared import Inches, Pt

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DOCX = REPO_ROOT / "report" / "ProjectReport.docx"
GANTT_PNG = REPO_ROOT / "report" / "gantt_plan_vs_actual.png"


def _make_gantt_png(out_png: Path) -> None:
    out_png.parent.mkdir(parents=True, exist_ok=True)
    tasks = [
        ("Literature Review", 1, 3, 1, 4),
        ("Problem & Scope", 2, 4, 2, 5),
        ("Architecture & Design", 4, 7, 4, 8),
        ("Implementation (Track A/B)", 6, 10, 6, 12),
        ("Testing & Offline Eval", 10, 14, 9, 14),
        ("Live Linux VM Run (USER)", 11, 13, 14, 15),
        ("Report & Paper Draft", 13, 15, 13, 15),
    ]
    fig, ax = plt.subplots(figsize=(8.2, 3.8))
    y = np.arange(len(tasks))[::-1]
    for yi, (name, ps, pe, as_, ae) in zip(y, tasks):
        ax.barh(
            yi + 0.16, pe - ps + 1, left=ps - 0.5, height=0.28, color="#0072B2", alpha=0.85, label="Planned" if yi == len(tasks) - 1 else ""
        )
        color = "#E69F00" if "USER" in name else "#009E73"
        ax.barh(
            yi - 0.16,
            ae - as_ + 1,
            left=as_ - 0.5,
            height=0.28,
            color=color,
            alpha=0.85,
            label="Actual / Pending (USER)" if yi in (len(tasks) - 1, 1) else "",
        )
    ax.set_yticks(y)
    ax.set_yticklabels([t[0] for t in tasks], fontsize=8.5)
    ax.set_xticks(range(1, 16))
    ax.set_xlabel("Semester Week (15-Week Synopsis Plan)")
    ax.set_title("Plan vs. Actual Schedule (Orange = Pending User VM Run)", fontsize=10, fontweight="bold")
    ax.grid(axis="x", alpha=0.3)
    handles, labels = ax.get_legend_handles_labels()
    by_lbl = dict(zip(labels, handles))
    ax.legend(by_lbl.values(), by_lbl.keys(), loc="lower right", fontsize=8)
    fig.tight_layout()
    fig.savefig(out_png, dpi=150)
    plt.close(fig)


def _add_table(doc: Document, headers: list[str], rows: list[list[str]]) -> None:
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Table Grid"
    for i, h in enumerate(headers):
        run = t.rows[0].cells[i].paragraphs[0].add_run(h)
        run.bold = True
        run.font.size = Pt(8.5)
    for r in rows:
        cells = t.add_row().cells
        for i, val in enumerate(r):
            run = cells[i].paragraphs[0].add_run(str(val))
            run.font.size = Pt(8)


def build_report() -> Path:
    OUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    _make_gantt_png(GANTT_PNG)
    doc = Document()

    # University template placeholders (NEVER fabricate approvals/signatures!)
    for title, body in (
        (
            "[TEMPLATE PLACEHOLDER — COVER PAGE]",
            "Apply official Amrita School of Computing, Mysuru cover template.\nWorking Title (TITLE_DECISION_PENDING): Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks\nTeam 42: Pradhyumna P (MY.AC.P2MCA25234), Dhyan H. D. (MY.AC.P2MCA25216)\nGuide: Dr. Rachaita Dutta | Co-guide: Santhosh Kumar B. J.",
        ),
        (
            "[TEMPLATE PLACEHOLDER — CERTIFICATE]",
            "Insert official signed college bonafide certificate page here. (No signatures or approvals fabricated.)",
        ),
        (
            "[TEMPLATE PLACEHOLDER — DECLARATION]",
            "Insert signed student originality declaration page here. (Apply Amrita font/margin template.)",
        ),
        ("[TEMPLATE PLACEHOLDER — ACKNOWLEDGEMENT]", "Insert student acknowledgement page here."),
    ):
        doc.add_heading(title, level=1)
        doc.add_paragraph(body)
        doc.add_page_break()

    doc.add_heading("Abstract", level=1)
    doc.add_paragraph(
        "This MCA final-year project implements and evaluates a two-tier encrypted-traffic Intrusion Prevention System (IPS) "
        "prototype alongside a complementary synopsis-complete offline evaluation track. Track A pairs an eBPF/XDP fast path "
        "(ebpf/ips_engine.c, SCHEMA_VERSION 4, progressive checkpoints k in {4, 8, 16}, canonical LRU flow tracking, fail-open shedding) "
        "with lightweight INT8 ONNX autoencoders, POT/GPD EVT and split-conformal tail calibration, a four-gate poisoning-aware drift "
        "guard (G1-G4; evaluated offline, where it resisted poisoning but accepted no benign update either), and a Tier-2 SlowC2Tracker (alert-only when live). Track B (ips/synopsis_track/) delivers the synopsis-promised supervised classifiers "
        "(Random Forest, Linear SVM, Hoeffding Tree, SmallNN INT8), anomaly detectors (Isolation Forest, Autoencoder INT8), calibrated "
        "risk fusion, ALLOW/THROTTLE/BLOCK policy enforcement with a simulated token bucket, multi-family LOAO unseen-class evaluation, "
        "and ADWIN/Page-Hinkley drift delay and recovery tracking. Honesty notice: no physical Raspberry Pi hardware was measured, "
        "attacks are evaluated as unseen classes rather than CVE zero-days, and the full pre-registered live detection test has not been run; exploratory quick runs flagged almost all benign testbed "
        "traffic. A One-Class SVM baseline on 4 packets outperforms the 4-packet autoencoder, and two-stage unsupervised IoT "
        "detection already exists on programmable switches (HorusEye, USENIX Security 2023) "
        "(see docs/LINUX_EVIDENCE.md)."
    )

    doc.add_heading("1. Introduction", level=1)
    doc.add_paragraph(
        "Encrypted TLS 1.2/1.3 traffic dominates smart-home and IoT networks, preventing signature-based payload inspection without "
        "fragile TLS termination. This project addresses four challenges: early-packet inline detection without decryption, "
        "lightweight gateway-feasible inference, poisoning-resistant drift adaptation, and honest evaluation across both per-packet "
        "and flow-statistic public benchmarks. Working title wording remains TITLE_DECISION_PENDING pending guide sign-off "
        "(docs/SCOPE_CHANGE_MEMO.md)."
    )

    doc.add_heading("2. Literature Review & Reference Mapping", level=1)
    doc.add_paragraph(
        "All cited works are uniquely numbered [1]..[N] directly from paper/references_status.csv (37/37 verified primary DOIs/URLs). "
        "The synopsis table's reported reuse of [1] across rows 10-13 is explicitly tracked in docs/SYNOPSIS_FIXES.md pending upload "
        "of the original synopsis .docx into docs/source_documents/."
    )
    refs_path = REPO_ROOT / "paper" / "references_status.csv"
    with refs_path.open("r", encoding="utf-8") as f:
        ref_rows = list(csv.DictReader(f))
    _add_table(
        doc,
        ["Ref", "Authors (Year)", "Title", "Venue", "DOI / Source"],
        [[f"[{i}]", f"{r['authors']} ({r['year']})", r["title"][:65], r["venue"], r["identifier"][:45]] for i, r in enumerate(ref_rows, 1)],
    )

    doc.add_heading("3. Problem Statement, Objectives (O1–O5) & RTM Status", level=1)
    rtm_path = REPO_ROOT / "docs" / "rtm.csv"
    if rtm_path.exists():
        with rtm_path.open("r", encoding="utf-8") as f:
            rtm_rows = list(csv.DictReader(f))
        _add_table(
            doc,
            ["ID", "Commitment", "Evidence", "Verdict", "Owner"],
            [[r["ID"], r["Commitment"][:55], r["Evidence_class"], r["Verdict"], r["Owner"]] for r in rtm_rows[:30]],
        )
        doc.add_paragraph(f"(Showing first 30 of {len(rtm_rows)} rows; complete matrix in docs/RTM.md and docs/rtm.csv.)")

    doc.add_heading("4. Requirements & Threat Model", level=1)
    doc.add_paragraph(
        "Scope: TLS 1.2/1.3 over TCP IPv4 (QUIC/HTTP3 and IPv6 out of scope per docs/spec.md). Resource profiles emulate constrained "
        "gateways via Linux systemd cgroups S (30% CPU / 256 MB), M (50% / 512 MB), and L (200% / 1 GB) on user space; generic XDP "
        "runs unconstrained in kernel context. Attack generators enforce an RFC1918/loopback destination safety guard "
        "(traffic/attacks/_safety_guard.py)."
    )

    doc.add_heading("5. System Design (Track A & Track B)", level=1)
    doc.add_paragraph(
        "Track A implements a two-tier eBPF/XDP + Python/ONNX INT8 architecture (docs/ARCHITECTURE.md) with progressive checkpoints "
        "[4, 8, 16], canonical bidirectional flow keys, sticky DROP / late BYPASS verdicts, fail-open shedding, G1-G4 poisoning-aware "
        "drift guard, and SlowC2Tracker. Track B (ips/synopsis_track/) adds supervised classifiers, risk fusion, ALLOW/THROTTLE/BLOCK "
        "policy engine (with XDP THROTTLE design note in docs/ARCHITECTURE.md §5.2), LOAO folds, ADWIN/Page-Hinkley drift delay/recovery, "
        "and an event-driven simulator."
    )

    doc.add_heading("6. Implementation & Software Quality", level=1)
    doc.add_paragraph(
        "Core modules pass ruff check/format, mypy, vulture, yamllint, bandit (0 High), and pip-audit -r requirements.txt (0 known "
        "vulnerabilities). C structs match Python ctypes via ips/engine/c_struct_parser.py, and both eBPF C files compile cleanly with "
        "zig cc -target bpfel-freestanding (V2-compile static check only)."
    )

    doc.add_heading("7. Testing & Verification Matrix (Evidence Classes)", level=1)
    ev_rows = [
        ["Unit & Hypothesis property tests", "UNIT (V1)", "Passing on Windows Python 3.12 (see docs/AUDIT_RUN.md)"],
        ["Adversarial mutation testing", "UNIT (V1)", "34/34 mutants KILLED (0 survived)"],
        ["eBPF/XDP static compile (zig cc)", "V2-compile", "0 warnings (not kernel verifier execution)"],
        ["VM S4 attach & S6e UDP drop", "USER-REPORTED-VM", "PASS on Ubuntu kernel 7.0.0-38 (2026-12-03, pre-P11)"],
        [
            "VM S6 equivalence",
            "USER-REPORTED-VM",
            "content matches (45 flows; sizes/dirs 100% in 4 of 5 runs); timing tails NOT within bound under VirtualBox (p95 764-4129 us, p99 3256-10126 us): FAIL (4a93dd6)",
        ],
        ["VM S6c stage", "USER-REPORTED-VM", "PASS (2026-12-20)"],
        [
            "Live detection with trained models",
            "NEEDS-LINUX",
            "Full pre-registered run NOT DONE; quick runs only (USER-REPORTED-VM), with high benign false positives on testbed traffic",
        ],
    ]
    _add_table(doc, ["Verification Layer", "Evidence Class", "Observed Status"], ev_rows)

    doc.add_heading("8. Results — Track A (REAL PUBLIC DATA, Offline, One C2 Family Merlin)", level=1)
    ta_csv = REPO_ROOT / "demo" / "evidence" / "real" / "results_main.csv"
    if ta_csv.exists():
        df_a = pd.read_csv(ta_csv)
        cols = [
            c
            for c in ("checkpoint_k", "model", "auroc_mean", "auprc_mean", "tpr_at_0p01_mean", "achieved_fpr_0p01_mean")
            if c in df_a.columns
        ]
        if cols:
            sub = df_a[cols].head(15)
            _add_table(
                doc, cols, [[f"{v:.4f}" if isinstance(v, float) else str(v) for v in r] for r in sub.itertuples(index=False, name=None)]
            )
    doc.add_paragraph(
        "Honest negative findings: 36.97% of Merlin C2 flows end before k=16; zero-shot TQH-C2 -> IoT-23 FPR is 0.818-1.000; "
        "SlowC2Tracker achieves 0% recall on 1,800s/3,600s beacons within ~1h captures and triggers 12.37-52.38% FPs on periodic IoT-23 benign pairs."
    )
    res_ta_final = REPO_ROOT / "demo" / "evidence" / "real" / "final_offline" / "loco_cv.csv"
    if res_ta_final.exists():
        dfl = pd.read_csv(res_ta_final)
        doc.add_heading("8.1 Track A 12-Capture LOCO-CV (C1)", level=2)
        _add_table(
            doc,
            list(dfl.columns),
            [[f"{v:.4f}" if isinstance(v, float) else str(v) for v in r] for r in dfl.itertuples(index=False, name=None)],
        )

    doc.add_heading("9. Results — Track B (Synopsis-Complete, OFFLINE / SIMULATED)", level=1)
    tb_csv = REPO_ROOT / "demo" / "evidence" / "track_b" / "comparison.csv"
    if tb_csv.exists():
        dfb = pd.read_csv(tb_csv)
        cols = [
            c
            for c in ("dataset", "model", "f1", "balanced_acc", "auroc", "fpr_at_tpr90", "model_size_kb", "latency_b1_p50_us")
            if c in dfb.columns
        ]
        _add_table(
            doc, cols, [[f"{v:.4f}" if isinstance(v, float) else str(v) for v in r] for r in dfb[cols].itertuples(index=False, name=None)]
        )
    else:
        doc.add_paragraph("PENDING: Track B dataset download/run in progress (see docs/RESULTS_TRACKB.md).")

    doc.add_heading("10. Plan vs. Actual (15-Week Gantt)", level=1)
    doc.add_picture(str(GANTT_PNG), width=Inches(6.3))

    doc.add_heading("11. Limitations, Threats to Validity & Ethics", level=1)
    doc.add_paragraph(
        "Key limitations (detailed in docs/LIMITATIONS.md): emulated gateway rather than physical Raspberry Pi; single C2 family "
        "(Merlin) in Track A; S6 timing tails not within the pre-registered bound under VirtualBox (hypothesis-level train/serve timestamp-skew risk; bare-metal repeat pending); CICFlowMeter labeling/duplicate artifacts in "
        "CIC-IDS2018 (Engelen 2021, Liu 2022); zero-shot cross-domain collapse on UDP-heavy IoT-23; energy values are analytical ESTIMATE. "
        "Ethics: zero payload decryption, RFC1918/testbed-only attack guards, reviewable JSONL decision/update logs."
    )

    doc.add_heading("12. Conclusion & Future Work", level=1)
    doc.add_paragraph(
        "Both Track A and Track B software stacks, static eBPF checks, audits, and offline real-data evaluations are complete on Windows. "
        "Remaining external work consists of running the pre-registered live tests (scripts/run_live_detection.py) on the Ubuntu VM, "
        "resolving S6 timing diagnostics, securing guide sign-off on docs/SCOPE_CHANGE_MEMO.md, and applying Amrita's thesis template."
    )

    doc.add_heading("Appendices", level=1)
    comp_path = REPO_ROOT / "docs" / "COMPLETION_STATUS.md"
    doc.add_paragraph(
        "Appendix A: Reproduction commands (`python -m ips.reproduce_offline --real`, `python -m ips.synopsis_track.run_trackb`, "
        "`scripts/run_all_experiments.sh --quick/--full`, `scripts/ingest_vm_results.py`).\n"
        "Appendix B: Scope-change memo (`docs/SCOPE_CHANGE_MEMO.md`), dataset provenance (`docs/DATA_PROVENANCE.md`), "
        f"completion rubric (`{comp_path.name}`), and synopsis reference fixes (`docs/SYNOPSIS_FIXES.md`)."
    )

    _ = json
    doc.save(str(OUT_DOCX))
    return OUT_DOCX


if __name__ == "__main__":
    p = build_report()
    print(f"[DONE] Wrote {p} ({p.stat().st_size:,} B)")
