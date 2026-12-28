#!/usr/bin/env python3
"""Build the IEEE paper: graphs, numbers from result files, then LaTeX."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from paper.fill_numbers import build_values_dict, render_template  # noqa: E402

EV = REPO / "demo" / "evidence" / "real"


def _rows(rows: list[list[str]]) -> str:
    return "\n".join(" & ".join(r) + r"\\" for r in rows)


def table_values() -> dict[str, str]:
    m = pd.read_csv(EV / "results_main.csv")
    reach = m[m.subset == "reach_k"]
    models = [
        ("Autoencoder_INT8", "Autoencoder INT8"),
        ("Autoencoder_FP32", "Autoencoder FP32"),
        ("OneClassSVM", "One-Class SVM"),
        ("IsolationForest", "Isolation Forest"),
        ("PacketSizeStatsThreshold", "Size statistics"),
        ("SlowC2TrackerAlone", "Beacon tracker"),
        ("RandomScorer", "Random"),
    ]
    main = []
    for key, name in models:
        for k in (4, 8, 16):
            r = reach[(reach.model == key) & (reach.checkpoint_k == k)].iloc[0]
            main.append(
                [name if k == 4 else "", str(k)]
                + [f"{r[c]:.4f}" for c in ("auroc_mean", "tpr_at_1e3_mean", "tpr_at_1e2_mean")]
                + [f"{r.achieved_fpr_at_1e2_mean:.5f}", f"{r.iot23_zero_shot_fpr_1e2_mean:.4f}"]
            )

    d = pd.read_csv(EV / "results_delay.csv")
    d = d[d.slice == "overall"].set_index("scheme")
    delay = [
        [name, f"{d.loc[k, 'achieved_benign_fpr_mean']:.5f}", f"{d.loc[k, 'tpr_mean']:.4f}"]
        + [f"{d.loc[k, 'mean_c2_packets_leaked']:.2f}", f"{d.loc[k, 'p50_c2_ttv_s_detected']:.3f}"]
        for k, name in [
            ("single_k4", "Only $k=4$"),
            ("single_k8", "Only $k=8$"),
            ("single_k16", "Only $k=16$"),
            ("progressive_4_8_16_equal", "Progressive, equal"),
            ("progressive_4_8_16_front_loaded", "Progressive, front"),
        ]
    ]

    c = pd.read_csv(EV / "results_threshold_calibration.csv")
    c = c[c.checkpoint_k == 16].sort_values("target_fpr")
    cal = [
        [f"{r.target_fpr:g}", f"{r.tqh_evt_fpr_mean:.5f}", f"{r.tqh_conformal_fpr_mean:.5f}", f"{r.tqh_3sigma_fpr_mean:.5f}"]
        for r in c.itertuples()
    ]

    x = pd.read_csv(EV / "results_drift_replay.csv")
    drift = []
    for sc, sname in [
        ("Real_S1_Benign_IoT23_Shift", "S1 benign shift"),
        ("Real_S3_SingleDevice_Poison", "S3 one poisoner"),
        ("Real_S4_Coordinated_Poison", "S4 three poisoners"),
    ]:
        for i, (mk, mname) in enumerate([("static", "Static"), ("plain_adwin_retrain", "Unguarded"), ("guarded_G1_G4", "Guarded")]):
            r = x[(x.scenario == sc) & (x.method == mk)].iloc[0]
            drift.append(
                [sname if i == 0 else "", mname, f"{r.final_threshold:.3f}"]
                + [f"{r.post_shift_canary_tpr:.3f}", f"{r.post_shift_clean_benign_fpr:.3f}"]
            )

    k16_all = m[(m.model == "Autoencoder_INT8") & (m.checkpoint_k == 16) & (m.subset == "all_flows_masked")].iloc[0]
    return {
        "tbl_main": _rows(main),
        "tbl_delay": _rows(delay),
        "tbl_cal": _rows(cal),
        "tbl_drift": _rows(drift),
        "k16_all_fpr": f"{k16_all.achieved_fpr_at_1e2_mean:.4f}",
    }


def main() -> int:
    subprocess.run([sys.executable, str(HERE / "make_figures.py")], check=True)
    values = {**build_values_dict(), **table_values()}
    text = render_template((HERE / "main.template.tex").read_text(encoding="utf-8"), values, is_latex=True)
    if "PENDING" in text:
        raise SystemExit("unfilled value in main.template.tex")
    (HERE / "ieee_paper.tex").write_text(text, encoding="utf-8")
    bib = (REPO / "paper" / "references.bib").read_text(encoding="utf-8")
    # "note" fields hold our own verification log, which does not belong in a printed reference list
    bib = re.sub(r"(?m)^\s*note\s*=\s*[{\"][^\n]*verified[^\n]*\n", "", bib, flags=re.I)
    (HERE / "references.bib").write_text(bib, encoding="utf-8")
    if shutil.which("latexmk"):
        subprocess.run(
            ["latexmk", "-pdf", "-interaction=nonstopmode", "-halt-on-error", "ieee_paper.tex"], cwd=HERE, check=True, capture_output=True
        )
        subprocess.run(["latexmk", "-c", "ieee_paper.tex"], cwd=HERE, check=True, capture_output=True)
        (HERE / "ieee_paper.bbl").unlink(missing_ok=True)
    print("[+] built paper/ieee/ieee_paper.tex" + (" and .pdf" if (HERE / "ieee_paper.pdf").exists() else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
