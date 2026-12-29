#!/usr/bin/env python3
"""Build the IEEE paper: graphs, numbers from result files, then LaTeX."""

from __future__ import annotations

import json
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


def _span(values: list[float]) -> str:
    lo, hi = f"{min(values):.1f}", f"{max(values):.1f}"
    return lo if lo == hi else f"{lo}--{hi}"


def live_values() -> dict[str, str]:
    """Live-run counts, test-split reachability and timing extremes, all read from committed files."""
    ev = REPO / "results" / "evidence_vm"
    d = json.loads((ev / "20261228_live" / "live_summary.json").read_text(encoding="utf-8"))
    l1, l2 = d["L1"], d["L2"]
    n = l2["per_class"]
    pct = lambda counts, total: _span([100.0 * c / total for c in counts])  # noqa: E731
    out = {"live_per_class": str(n), "live_recall_bar": "80"}
    for t in ("1e3", "1e2"):
        out[f"live_recall_{t}"] = pct(l2[f"live_c2_{t}"], n)
        out[f"off_recall_{t}"] = pct(l2[f"offline_c2_{t}"], n)
        out[f"live_fpr_{t}"] = pct(l2[f"live_fp_{t}"], n)
        out[f"live_agree_{t}"] = pct(l2[f"agree_{t}"], 2 * n)
    out["live_agree_min"] = f"{min(100.0 * c / (2 * n) for t in ('1e3', '1e2') for c in l2[f'agree_{t}']):.1f}"
    out["live_completed"] = str(l2["enforce"]["completed"])
    out["live_flows"] = str(l2["enforce"]["flows"])
    fpr = [100.0 * a / b for a, b in zip(l1["flagged_1e3"], l1["flows"])]
    out["live_l1_fpr_1e3"] = _span(fpr)
    out["live_l1_fpr_min"] = f"{min(fpr):.1f}"
    out["live_tier2"] = _span(l1["tier2_alerts"]).replace(".0", "")
    for key, name in (("live_a1", "a1_flood"), ("live_a5", "a5_bruteforce")):
        out[key] = _span([100.0 * a / b for a, b in d["L3_flagged_1e3"][name]])
    out["live_bystander"] = f"{sum(d['L4']['bystander_ok'])} of {sum(d['L4']['bystander_total'])}"

    site = json.loads((REPO / "results" / "exploratory" / "site_calibration" / "results.json").read_text(encoding="utf-8"))
    flagged, after = site["flagged_flows"], "after alpha_0.001"
    ben = flagged["L1_rep3_benign"]
    out["site_fp_1e3"], out["site_benign_n"] = str(ben[after]), f"{ben['flows']:,}"
    out["site_fp_1e2"] = str(ben["after alpha_0.01"])
    missed = [v for k, v in flagged.items() if not k.startswith("L1_")]
    out["site_attack_hits"] = str(sum(v[after] + v["after alpha_0.01"] for v in missed))
    for k in (4, 8, 16):
        med = site["median_score"][str(k)]
        out[f"site_med_ben_k{k}"] = f"{med['testbed_benign']:.3f}"
        out[f"site_med_c2_k{k}"] = f"{med['replayed_c2']:.3f}"
    enf = site["enforce"]
    out["enf_dropped"] = str(enf["got_drop_verdict"])
    out["enf_unfinished"] = str(enf["unfinished"])
    out["enf_finished_dropped"] = str(enf["finished_despite_drop_verdict"])
    assert enf["unfinished"] == enf["unfinished_with_drop_verdict"]

    audit = pd.read_csv(EV / "tqh_c2_pcap_audit.csv")
    test = audit[audit.split_role == "test"]
    total = test.c2_flows.sum()
    for k in (8, 16):
        count = round(float((test[f"c2_reach_k{k}"] * test.c2_flows).sum()))
        out[f"test_reach_k{k}"] = f"{count:,}"
        out[f"test_reach_k{k}_pct"] = f"{100.0 * count / total:.2f}"

    diag = json.loads((ev / "20261228_verify" / "equivalence_diagnostics.json").read_text(encoding="utf-8"))
    worst = max(diag["per_position"], key=lambda r: r["max_us"])
    out["s6_max_us"] = f"{worst['max_us']:,.0f}"
    out["s6_max_pos"] = str(worst["position"])
    out["cal_n_k16"] = f"{round(1 / float(build_values_dict()['conf_min_alpha']) - 1):,}"
    return out


def main() -> int:
    subprocess.run([sys.executable, str(HERE / "make_figures.py")], check=True)
    values = {**build_values_dict(), **table_values(), **live_values()}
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
