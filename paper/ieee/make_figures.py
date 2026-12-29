#!/usr/bin/env python3
"""Draw the IEEE paper graphs (vector PDF) directly from the committed result files."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[2]
EV = REPO / "demo" / "evidence" / "real"
OUT = Path(__file__).resolve().parent / "figures"

# Categorical slots in fixed order (validated); hatches and markers keep them distinct in grayscale print.
COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600"]
HATCHES = ["", "////", "....", "xxxx"]
MARKERS = ["o", "s", "^", "D"]
W1, W2 = 3.45, 7.1  # IEEE column and page widths in inches

plt.rcParams.update(
    {
        "font.family": "serif",
        "font.size": 7.5,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.axisbelow": True,
        "axes.grid": True,
        "grid.linewidth": 0.4,
        "grid.color": "#dddddd",
        "legend.frameon": False,
        "legend.fontsize": 7,
        "hatch.linewidth": 0.5,
        "pdf.fonttype": 42,
    }
)


def csv(name: str) -> pd.DataFrame:
    return pd.read_csv(EV / name)


def save(fig, name: str) -> None:
    OUT.mkdir(exist_ok=True)
    fig.savefig(OUT / f"{name}.pdf", bbox_inches="tight", metadata={"CreationDate": None})
    plt.close(fig)


def grouped(ax, groups, series, labels, fmt="{:.2f}", ylim=1.18, rotate=90):
    x = np.arange(len(groups))
    w = 0.8 / len(series)
    for i, (vals, lab) in enumerate(zip(series, labels)):
        bars = ax.bar(
            x + (i - (len(series) - 1) / 2) * w,
            vals,
            w * 0.9,
            label=lab,
            color=COLORS[i],
            hatch=HATCHES[i],
            edgecolor="black",
            linewidth=0.4,
        )
        ax.bar_label(bars, labels=[fmt.format(v) for v in vals], fontsize=5.5, rotation=rotate, padding=2)
    ax.set_xticks(x, groups)
    ax.set_ylim(0, ylim)
    if ylim < 2:
        ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.grid(axis="x", visible=False)


def main_results() -> None:
    m = csv("results_main.csv")
    m = m[m.subset == "reach_k"]
    models = ["Autoencoder_INT8", "OneClassSVM", "IsolationForest", "PacketSizeStatsThreshold"]
    names = ["Autoencoder (INT8)", "One-Class SVM", "Isolation Forest", "Size statistics"]
    fig, axes = plt.subplots(1, 2, figsize=(W2, 2.3))
    for ax, col, title in zip(axes, ["auroc_mean", "tpr_at_1e2_mean"], ["(a) AUROC", "(b) Recall at 1% target"]):
        series = [[float(m[(m.model == mod) & (m.checkpoint_k == k)][col].iloc[0]) for k in (4, 8, 16)] for mod in models]
        grouped(ax, ["k = 4", "k = 8", "k = 16"], series, names, ylim=1.3)
        ax.set_title(title, fontsize=8)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="lower center", ncol=4, bbox_to_anchor=(0.5, -0.08))
    save(fig, "g_detection")


def progressive() -> None:
    d = csv("results_delay.csv")
    d = d[d.slice == "overall"].set_index("scheme")
    keys = ["single_k4", "single_k8", "single_k16", "progressive_4_8_16_equal"]
    names = ["4", "8", "16", "prog."]
    fig, axes = plt.subplots(1, 2, figsize=(W1, 1.9), gridspec_kw={"wspace": 0.45})
    for ax, col, title, fmt, top in [
        (axes[0], "tpr_mean", "(a) End-to-end recall", "{:.3f}", 1.25),
        (axes[1], "mean_c2_packets_leaked", "(b) C2 packets passed", "{:.1f}", 24),
    ]:
        grouped(ax, names, [[float(d.loc[k, col]) for k in keys]], ["value"], fmt=fmt, ylim=top, rotate=0)
        ax.set_title(title, fontsize=7.5)
        ax.tick_params(axis="x", labelsize=6.5)
    save(fig, "g_progressive")


def matched() -> None:
    d = json.loads((REPO / "results" / "exploratory" / "matched_fpr.json").read_text())["methods"]
    keys = [
        "progressive 4/8/16",
        "autoencoder, checkpoint 8 only",
        "autoencoder, checkpoint 16 only",
        "One-Class SVM, checkpoint 8 only (174 support vectors)",
    ]
    names = ["Progressive 4/8/16", "Autoencoder, k=8", "Autoencoder, k=16", "One-Class SVM, k=8"]
    fig, ax = plt.subplots(figsize=(W1, 2.2))
    for i, (k, n) in enumerate(zip(keys, names)):
        pts = sorted(d[k], key=float)
        x = np.arange(len(pts)) + (i - 1.5) * 0.14
        ax.plot(x, [d[k][p]["recall"] for p in pts], color=COLORS[i], marker=MARKERS[i], ls="none", ms=4.5, label=n)
        ax.set_xticks(range(len(pts)), pts)
    ax.grid(axis="x", visible=False)
    ax.set_xlabel("Maximum benign false-positive rate")
    ax.set_ylabel("Recall")
    ax.set_ylim(0, 1.05)
    ax.legend(loc="lower right")
    save(fig, "g_matched")


def calibration() -> None:
    d = csv("results_threshold_calibration.csv")
    d = d[d.checkpoint_k == 16].sort_values("target_fpr")
    fig, ax = plt.subplots(figsize=(W1, 2.2))
    x = d.target_fpr.to_numpy()
    ax.plot(x, x, color="#777777", lw=0.8, label="Ideal")
    for i, (col, n) in enumerate(
        [("tqh_evt_fpr_mean", "EVT"), ("tqh_conformal_fpr_mean", "Split-conformal"), ("tqh_3sigma_fpr_mean", r"Mean + 3$\sigma$")]
    ):
        ax.plot(x, d[col].replace(0, np.nan), color=COLORS[i], marker=MARKERS[i], ls=["-", "--", ":"][i], ms=4, lw=1.3, label=n)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Target false-positive rate")
    ax.set_ylabel("Achieved benign FPR")
    ax.axvline(1 / 1953, color="#999999", lw=0.7, ls=":")
    ax.legend(loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=2)
    save(fig, "g_calibration")


def ablation() -> None:
    a = pd.read_csv(REPO / "results" / "exploratory" / "ablation_controlled" / "summary.csv")
    targets = ["1e3", "1e2"]
    names = ["0.001", "0.01"]

    def val(k, subset, variant, metric):
        row = a[(a.checkpoint_k == k) & (a.subset == subset) & (a.variant == variant) & (a.metric == metric)]
        return float(row["mean"].iloc[0])

    fig, axes = plt.subplots(1, 2, figsize=(W1, 2.0), gridspec_kw={"wspace": 0.45})
    panels = [
        (axes[0], 8, "reach_k", "tpr", "raw_iat", "Raw gaps", "(a) Recall, k=8", 1.25),
        (axes[1], 16, "all_flows", "fpr", "no_mask", "No mask", "(b) Benign FPR, k=16", 0.34),
    ]
    for ax, k, subset, metric, variant, label, title, top in panels:
        series = [[val(k, subset, v, f"{metric}_{t}") for t in targets] for v in ("full", variant)]
        grouped(ax, names, series, ["Full", label], ylim=top, rotate=90)
        ax.set_title(title, fontsize=7.5)
        ax.set_xlabel("Target FPR", fontsize=6.5)
        ax.legend(loc="upper left", fontsize=5.5)
    save(fig, "g_ablation")


def drift() -> None:
    d = csv("results_drift_replay.csv")
    sc = ["Real_S1_Benign_IoT23_Shift", "Real_S3_SingleDevice_Poison", "Real_S4_Coordinated_Poison"]
    methods = ["static", "plain_adwin_retrain", "guarded_G1_G4"]
    names = ["Static", "Unguarded ADWIN", "Guarded (G1-G4)"]
    fig, axes = plt.subplots(3, 1, figsize=(W1, 4.3), sharex=True)
    cols = [
        ("final_threshold", "Final threshold", 0.42),
        ("post_shift_canary_tpr", "Canary recall", 1.35),
        ("post_shift_clean_benign_fpr", "Benign FPR", 1.35),
    ]
    for ax, (col, title, top) in zip(axes, cols):
        series = [[float(d[(d.scenario == s) & (d.method == m)][col].iloc[0]) for s in sc] for m in methods]
        grouped(ax, ["S1: benign\nshift", "S3: one\npoisoner", "S4: three\npoisoners"], series, names, ylim=top, rotate=0)
        ax.set_ylabel(title)
    fig.legend(*axes[0].get_legend_handles_labels(), loc="upper center", ncol=3, bbox_to_anchor=(0.5, 0.93))
    save(fig, "g_drift")


def tracker() -> None:
    t = csv("slow_c2_tracker_study.csv")
    t = t[t.split.str.startswith("analytical")].copy()
    ij = t.split.str.extract(r"_i(\d+)_j(\d+)").astype(int)
    t["interval"], t["jitter"] = ij[0], ij[1]
    fig, ax = plt.subplots(figsize=(W1, 2.0))
    for i, iv in enumerate([30, 300, 1800, 3600]):
        s = t[t.interval == iv].sort_values("jitter")
        ax.plot(s.jitter, s.c2_pair_recall, color=COLORS[i], marker=MARKERS[i], ls=["-", "--", "-.", ":"][i], ms=4, lw=1.3, label=f"{iv} s")
    ax.set_xlabel("Uniform timing jitter (%)")
    ax.set_ylabel("Host-pair recall")
    ax.set_ylim(0, 1.05)
    ax.legend(title="Beacon interval", loc="lower left")
    save(fig, "g_tracker")


def evasion() -> None:
    e = csv("real_evasion_cost_curve.csv").sort_values("min_goodput_kbps")
    fig, axes = plt.subplots(2, 1, figsize=(W1, 2.6), sharex=True)
    for ax, col, lab, top, fmt in [
        (axes[0], "max_score_ratio_progressive", "Score / threshold", 2.6, "{:.2f}"),
        (axes[1], "bandwidth_overhead_pct", "Overhead (%)", 580, "{:.0f}"),
    ]:
        ax.plot(e.min_goodput_kbps, e[col], color=COLORS[0], marker="o", ms=4, lw=1.3)
        ax.set_ylabel(lab)
        ax.set_ylim(0, top)
        for x, y in zip(e.min_goodput_kbps, e[col]):
            ax.annotate(fmt.format(y), (x, y), textcoords="offset points", xytext=(0, 4), ha="center", fontsize=5.5)
    axes[0].axhline(1, color=COLORS[1], lw=0.9, ls="--")
    axes[0].text(0.6, 1.12, "detection boundary", fontsize=5.5)
    axes[1].set_xscale("log")
    axes[1].margins(x=0.08)
    axes[1].set_xlabel("Attacker's required upload rate (KiB/s)")
    save(fig, "g_evasion")


def equivalence() -> None:
    d = json.loads((REPO / "results" / "evidence_vm" / "20261228_verify" / "equivalence_diagnostics.json").read_text())
    pp = d["per_position"]
    rows = list(pp.values()) if isinstance(pp, dict) else pp

    def get(r, p):
        return float(next(v for k, v in r.items() if k.lower().startswith(p)))

    fig, ax = plt.subplots(figsize=(W1, 1.9))
    pos = range(1, len(rows) + 1)
    for i, (p, n) in enumerate([("p50", "Median"), ("p95", "95th percentile"), ("max", "Maximum")]):
        ax.plot(pos, [get(r, p) for r in rows], color=COLORS[i], marker=MARKERS[i], ls=["-", "--", ":"][i], ms=3.5, lw=1.2, label=n)
    ax.set_xlabel("Inter-arrival gap position within the flow")
    ax.set_ylabel(r"|kernel $-$ capture| ($\mu$s)")
    ax.set_yscale("log")
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=3)
    ax.set_ylim(0.3, 10000)
    save(fig, "g_equivalence")


if __name__ == "__main__":
    for fn in (main_results, progressive, matched, calibration, ablation, drift, tracker, evasion, equivalence):
        fn()
    print(f"[+] wrote {len(list(OUT.glob('*.pdf')))} graphs to {OUT}")
