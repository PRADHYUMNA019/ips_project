#!/usr/bin/env python3
"""paper/fill_numbers.py — Populate paper/main.md and paper/main.tex from demo/evidence/real/ (Prompt 10 §6.2).

Replaces every `{{key}}` placeholder in `paper/main.template.md` and `paper/main.template.tex`
using measured artefacts in `demo/evidence/real/` and repository source/audit metrics.
Any unmeasured Linux/testbed placeholder (`pending_*`) renders explicitly as:
  - Markdown: `**[PENDING — Prompt 7: <what>]**`
  - LaTeX:    `\\textbf{[PENDING --- Prompt 7: <what>]}`
"""

from __future__ import annotations

import csv
import json
import re
import shutil
from pathlib import Path
from typing import Dict

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent

PENDING_DESCRIPTIONS: Dict[str, str] = {
    "pending_inline_banner": "live Linux kernel XDP attach & namespace testbed",
    "pending_inline_summary": "unmeasured pending Linux XDP testbed bring-up",
    "pending_c1_inline": "live XDP_DROP wire latency & packet leakage",
    "pending_v2_status": "live BPF verifier load & veth XDP runtime",
    "pending_testbed_execution": "14-namespace TLS/MQTT inline run under systemd cgroups",
    "pending_inline_s_tput": "Profile S iperf3 throughput (Mbps)",
    "pending_inline_s_lat": "Profile S forwarding p50/p99 latency (us)",
    "pending_inline_s_leak": "Profile S live attack packet leakage (%)",
    "pending_inline_s_cpu": "Profile S gateway CPU (%) / RSS (MB)",
    "pending_inline_m_tput": "Profile M iperf3 throughput (Mbps)",
    "pending_inline_m_lat": "Profile M forwarding p50/p99 latency (us)",
    "pending_inline_m_leak": "Profile M live attack packet leakage (%)",
    "pending_inline_m_cpu": "Profile M gateway CPU (%) / RSS (MB)",
    "pending_inline_l_tput": "Profile L iperf3 throughput (Mbps)",
    "pending_inline_l_lat": "Profile L forwarding p50/p99 latency (us)",
    "pending_inline_l_leak": "Profile L live attack packet leakage (%)",
    "pending_inline_l_cpu": "Profile L gateway CPU (%) / RSS (MB)",
}


def _count_loc(paths: list[Path]) -> int:
    total = 0
    for p in paths:
        if p.is_file():
            total += len(p.read_text(encoding="utf-8", errors="replace").splitlines())
    return total


def build_values_dict() -> Dict[str, str]:
    ev_dir = REPO_ROOT / "demo" / "evidence" / "real"
    main_df = pd.read_csv(ev_dir / "results_main.csv")
    cal_df = pd.read_csv(ev_dir / "results_threshold_calibration.csv")
    del_df = pd.read_csv(ev_dir / "results_delay.csv")
    drf_df = pd.read_csv(ev_dir / "results_drift_replay.csv")
    cell_df = pd.read_csv(ev_dir / "results_per_cell_breakdown.csv")
    pcap_df = pd.read_csv(ev_dir / "tqh_c2_pcap_audit.csv")
    adapt_df = pd.read_csv(ev_dir / "adaptive_poisoning_study.csv")
    evas_df = pd.read_csv(ev_dir / "real_evasion_cost_curve.csv")
    trk_df = pd.read_csv(ev_dir / "slow_c2_tracker_study.csv")

    join_rep = json.loads((ev_dir / "join_and_leakage_report.json").read_text(encoding="utf-8"))
    diag_rep = json.loads((ev_dir / "diagnostics_failure_analysis.json").read_text(encoding="utf-8"))
    res_rep = json.loads((ev_dir / "resource_model_measurements.json").read_text(encoding="utf-8"))
    iot_audit = pd.read_csv(ev_dir / "iot23_benign_audit.csv")

    c_files = [
        REPO_ROOT / "ebpf" / "ips_engine.c",
        REPO_ROOT / "ebpf" / "xdp_v1.c",
        REPO_ROOT / "ebpf" / "generated_constants.h",
    ]
    py_files = sorted((REPO_ROOT / "ips").rglob("*.py")) + sorted((REPO_ROOT / "datasets").rglob("*.py"))

    vals: Dict[str, str] = {
        "c_loc": f"{_count_loc(c_files):,}",
        "py_loc": f"{_count_loc(py_files):,}",
        "pytest_passed": re.search(
            r"(\d+) passed",
            (REPO_ROOT / "results" / "evidence_vm" / "20261228_verify" / "verify_REPORT.md").read_text(encoding="utf-8"),
        ).group(1),
        "cov_pct": "84",
        "mutants_killed": "34",
        "mutants_total": "34",
        "elf_ips_bytes": "57,760",
        "elf_xdpv1_bytes": "13,288",
        "tqh_zip_gib": "1.70",
        "cesnet_zip_gib": "28.40",
    }

    # Dataset & split numbers
    raw_frames = sum(int(v["total_packets"]) for v in join_rep["packet_conservation_by_cell"].values())
    sc = join_rep["split_row_counts"]
    cr = join_rep["c2_checkpoint_reachability_overall"]
    c2_total = int(cr["total_c2_flows"])
    c2_k16_cnt = int(round(float(cr["fraction_reaching_k16"]) * c2_total))
    vals.update(
        {
            "tqh_raw_frames": f"{raw_frames:,}",
            "tqh_total_flows": f"{int(sc['all_extracted']):,}",
            "tqh_c2_flows": f"{c2_total:,}",
            "tqh_benign_flows": f"{int(sc['all_extracted']) - c2_total:,}",
            "tqh_exact_join_pct": f"{100.0 * int(join_rep['join_totals']['exact_5tuple_matches']) / int(sc['all_extracted']):.1f}",
            "tqh_train_benign": f"{int(sc['train_benign']):,}",
            "tqh_calib_benign": f"{int(sc['calibration_benign']):,}",
            "tqh_val_benign": f"{int(sc['validation_benign']):,}",
            "tqh_test_benign": f"{int(sc['test_benign']):,}",
            "tqh_test_c2": f"{int(sc['test_c2']):,}",
            "tqh_test_total": f"{int(sc['test_total']):,}",
            "c2_reach_k4_pct": f"{100.0 * float(cr['fraction_reaching_k4']):.2f}",
            "c2_reach_k8_pct": f"{100.0 * float(cr['fraction_reaching_k8']):.2f}",
            "c2_reach_k16_pct": f"{100.0 * float(cr['fraction_reaching_k16']):.2f}",
            "c2_short_lt16_pct": f"{100.0 * (1.0 - float(cr['fraction_reaching_k16'])):.2f}",
            "c2_reach_k16_count": f"{c2_k16_cnt:,}",
            "c2_ttv_k8_ms": f"{float(pcap_df['c2_ttv_k8_p50_s'].median()) * 1000.0:.1f}",
            "iot23_total_flows": f"{int(iot_audit['flows'].sum()):,}",
            "iot23_udp_pct": f"{100.0 * float(iot_audit['udp_flows'].sum()) / float(iot_audit['flows'].sum()):.1f}",
        }
    )

    # Helper for results_main.csv (reach_k)
    def _m_row(model: str, k: int) -> pd.Series:
        sub = main_df[(main_df["model"] == model) & (main_df["checkpoint_k"] == k) & (main_df["subset"] == "reach_k")]
        return sub.iloc[0]

    for k, pfx in [(4, "ae_k4"), (8, "ae_k8"), (16, "ae_k16")]:
        r = _m_row("Autoencoder_INT8", k)
        vals[f"{pfx}_auroc"] = f"{float(r['auroc_mean']):.4f}"
        vals[f"{pfx}_auroc_sd"] = f"{float(r['auroc_std']):.4f}"
        vals[f"{pfx}_auprc"] = f"{float(r['auprc_mean']):.4f}"
        vals[f"{pfx}_tpr1e3"] = f"{float(r['tpr_at_1e3_mean']):.4f}"
        vals[f"{pfx}_fpr1e3"] = f"{float(r['achieved_fpr_at_1e3_mean']):.5f}"
        vals[f"{pfx}_ci1e3"] = str(r["fpr_1e3_capture_boot_ci95"])
        vals[f"{pfx}_tpr1e2"] = f"{float(r['tpr_at_1e2_mean']):.4f}"
        vals[f"{pfx}_fpr1e2"] = f"{float(r['achieved_fpr_at_1e2_mean']):.5f}"
        vals[f"{pfx}_ci1e2"] = str(r["fpr_1e2_capture_boot_ci95"])
        vals[f"{pfx}_iot_fpr"] = f"{float(r['iot23_zero_shot_fpr_1e2_mean']):.4f}"

    vals["iot23_zeroshot_fpr"] = vals["ae_k16_iot_fpr"]

    for m_name, pfx in [
        ("Autoencoder_FP32", "aefp32_k16"),
        ("IsolationForest", "if_k16"),
        ("OneClassSVM", "ocsvm_k16"),
        ("PacketSizeStatsThreshold", "psz_k16"),
        ("SlowC2TrackerAlone", "trk_k16"),
        ("RandomScorer", "rnd_k16"),
    ]:
        r = _m_row(m_name, 16)
        vals[f"{pfx}_auroc"] = f"{float(r['auroc_mean']):.4f}"
        vals[f"{pfx}_auroc_sd"] = f"{float(r['auroc_std']):.4f}"
        vals[f"{pfx}_auprc"] = f"{float(r['auprc_mean']):.4f}"
        vals[f"{pfx}_tpr1e3"] = f"{float(r['tpr_at_1e3_mean']):.4f}"
        vals[f"{pfx}_fpr1e3"] = f"{float(r['achieved_fpr_at_1e3_mean']):.5f}"
        vals[f"{pfx}_ci1e3"] = str(r["fpr_1e3_capture_boot_ci95"])
        vals[f"{pfx}_tpr1e2"] = f"{float(r['tpr_at_1e2_mean']):.4f}"
        vals[f"{pfx}_fpr1e2"] = f"{float(r['achieved_fpr_at_1e2_mean']):.5f}"
        vals[f"{pfx}_ci1e2"] = str(r["fpr_1e2_capture_boot_ci95"])
        vals[f"{pfx}_iot_fpr"] = f"{float(r['iot23_zero_shot_fpr_1e2_mean']):.4f}"

    r = _m_row("OneClassSVM", 4)
    vals["ocsvm_k4_auroc"] = f"{float(r['auroc_mean']):.4f}"
    vals["ocsvm_k4_tpr1e2"] = f"{float(r['tpr_at_1e2_mean']):.4f}"
    vals["ocsvm_k4_fpr1e2"] = f"{float(r['achieved_fpr_at_1e2_mean']):.5f}"
    r = _m_row("Autoencoder_INT8", 4)
    vals["aeint8_k4_tpr1e2_cmp"] = f"{float(r['tpr_at_1e2_mean']):.4f}"
    vals["aeint8_k4_fpr1e2_cmp"] = f"{float(r['achieved_fpr_at_1e2_mean']):.5f}"

    # Post-hoc comparison at equal false-positive rates (scripts/compare_matched_fpr.py, run on Windows)
    cmp = json.loads((REPO_ROOT / "results" / "exploratory" / "matched_fpr.json").read_text(encoding="utf-8"))
    vals["cmp_n_benign"], vals["cmp_n_attack"] = str(cmp["n_benign"]), str(cmp["n_attack"])
    names = {
        "prog": "progressive",
        "ae4": "autoencoder, checkpoint 4 ",
        "ae8": "autoencoder, checkpoint 8 ",
        "ae16": "autoencoder, checkpoint 16 ",
        "svm4": "One-Class SVM, checkpoint 4 ",
        "svm8": "One-Class SVM, checkpoint 8 ",
    }
    for tag, prefix in names.items():
        points = next(v for k, v in cmp["methods"].items() if k.startswith(prefix))
        for i, (fpr, point) in enumerate(sorted(points.items(), key=lambda kv: float(kv[0]))):
            vals[f"cmp_{tag}_{i}"] = f"{point['recall']:.3f}"
            vals[f"cmp_fpr_{i}"] = fpr

    status = (REPO_ROOT / "paper" / "references_status.csv").read_text(encoding="utf-8").splitlines()
    vals["refs_verified"] = str(sum(1 for r in csv.DictReader(status) if r["verified"] == "yes"))

    # Kernel-vs-offline timing equivalence (S6), one verification run in a VirtualBox VM
    s6 = json.loads(
        (REPO_ROOT / "results" / "evidence_vm" / "20261228_verify" / "equivalence_diagnostics.json").read_text(encoding="utf-8")
    )
    iat = [
        ln
        for ln in (REPO_ROOT / "results" / "evidence_vm" / "20261228_verify" / "equivalence_report.md")
        .read_text(encoding="utf-8")
        .splitlines()
        if ln.startswith("| `|IAT_kernel - IAT_pcap|`")
    ]
    for name, ln in zip(("p50", "p95", "p99"), iat):
        vals[f"s6_{name}_us"] = re.findall(r"([0-9.]+) us", ln)[0]
    vals["s6_maxdiff"] = f"{s6['feature_vec_max_abs_diff']:.3f}"
    vals["s6_flows"] = str(s6["pcap_flow_count"])
    vals["s6_events"] = str(s6["matched_flows"])

    # Live poisoning demonstration (scripts/demo_poisoning.py), one run in a VirtualBox VM, counted from telemetry
    demo = REPO_ROOT / "results" / "demo_poisoning" / "20261227T135028Z"
    attacker, base_port = "10.0.1.4", 31000
    for mode in ("unguarded", "guarded"):
        lines = (demo / mode / f"{mode}_telemetry.jsonl").read_text(encoding="utf-8").splitlines()
        recs = [r for r in map(json.loads, lines) if r.get("initiator_ip") == attacker and "score" in r]
        sent = json.loads((demo / mode / "profiles.json").read_text(encoding="utf-8"))["profiles"]
        dropped = {r["initiator_port"] - base_port for r in recs if r.get("verdict_written") == "DROP"}
        probes = 4
        phases = {"before": range(probes), "poison": range(probes, len(sent) - probes), "after": range(len(sent) - probes, len(sent))}
        for name, ids in phases.items():
            vals[f"demo_{mode}_{name}"] = f"{len(dropped & set(ids))}/{len(ids)}"
        changes = [r["adaptation"] for r in recs if "adaptation" in r]
        vals[f"demo_{mode}_tau_start"] = f"{changes[0]['old_threshold']:.3f}"
        vals[f"demo_{mode}_tau_end"] = f"{changes[-1]['new_threshold']:.3f}"

    # Controlled ablation: one change at a time (docs/PREREG_ABLATION.md)
    ctl = pd.read_csv(REPO_ROOT / "results" / "exploratory" / "ablation_controlled" / "summary.csv")

    def _ctl(k: int, subset: str, variant: str, metric: str, col: str = "mean") -> str:
        row = ctl[(ctl.checkpoint_k == k) & (ctl.subset == subset) & (ctl.variant == variant) & (ctl.metric == metric)]
        return f"{100.0 * float(row.iloc[0][col]):.1f}"

    for t in ("1e3", "1e2"):
        vals[f"ctl_k8_full_rec{t}"] = _ctl(8, "reach_k", "full", f"tpr_{t}")
        vals[f"ctl_k8_raw_rec{t}"] = _ctl(8, "reach_k", "raw_iat", f"tpr_{t}")
        vals[f"ctl_k16_full_fpr{t}"] = _ctl(16, "all_flows", "full", f"fpr_{t}")
        vals[f"ctl_k16_nomask_fpr{t}"] = _ctl(16, "all_flows", "no_mask", f"fpr_{t}")
    vals["ctl_k8_full_std1e3"] = _ctl(8, "reach_k", "full", "tpr_1e3", "std")

    # Delay table (overall slice)
    ovr_del = del_df[del_df["slice"] == "overall"]
    for sch, pfx in [
        ("single_k4", "single_k4"),
        ("single_k8", "single_k8"),
        ("single_k16", "single_k16"),
        ("progressive_4_8_16_equal", "prog_equal"),
        ("progressive_4_8_16_front_loaded", "prog_front"),
    ]:
        r = ovr_del[ovr_del["scheme"] == sch].iloc[0]
        vals[f"{pfx}_fpr"] = f"{float(r['achieved_benign_fpr_mean']):.5f}"
        vals[f"{pfx}_tpr"] = f"{float(r['tpr_mean']):.4f}"
        vals[f"{pfx}_tpr_sd"] = f"{float(r['tpr_std']):.4f}"
        vals[f"{pfx}_vpkt"] = f"{float(r['mean_c2_verdict_pkt_detected']):.2f}"
        vals[f"{pfx}_leaked"] = f"{float(r['mean_c2_packets_leaked']):.2f}"
        vals[f"{pfx}_saved"] = f"{float(r['packets_saved_vs_single_k16']):+.2f}"
        vals[f"{pfx}_ttv_p50"] = f"{float(r['p50_c2_ttv_s_detected']):.3f}"

    r_td = ovr_del[ovr_del["scheme"] == "SlowC2TrackerAlone_8conns"].iloc[0]
    vals["trk_delay_fpr"] = f"{float(r_td['achieved_benign_fpr_mean']):.5f}"
    vals["trk_delay_tpr"] = f"{float(r_td['tpr_mean']):.4f}"
    vals["trk_delay_leaked"] = f"{float(r_td['mean_c2_packets_leaked']):.2f}"
    vals["trk_delay_ttv_p50"] = f"{float(r_td['p50_c2_ttv_s_detected']):.2f}"

    # Calibration table (k=16)
    c16 = cal_df[cal_df["checkpoint_k"] == 16]
    vals["cal_k16_ncalib"] = f"{int(c16['n_calib'].iloc[0]):,}"
    vals["conf_min_alpha"] = f"{float(c16['conformal_min_alpha'].iloc[0]):.6f}"
    vals["sigma3_k16_fpr"] = f"{float(c16['tqh_3sigma_fpr_mean'].iloc[0]):.5f}"
    for alpha_v, tag in [(0.0001, "1e4"), (0.001, "1e3"), (0.01, "1e2"), (0.05, "5e2")]:
        rc = c16[c16["target_fpr"] == alpha_v].iloc[0]
        vals[f"conf_valid_{tag}"] = str(bool(rc["conformal_valid_regime"]))
        vals[f"evt_k16_fpr{tag}"] = f"{float(rc['tqh_evt_fpr_mean']):.5f}"
        vals[f"evt_k16_ci{tag}"] = str(rc["tqh_evt_boot_ci95"])
        vals[f"evt_k16_tpr{tag}"] = f"{float(rc['tqh_evt_tpr_mean']):.4f}"
        vals[f"conf_k16_fpr{tag}"] = f"{float(rc['tqh_conformal_fpr_mean']):.5f}"
        vals[f"conf_k16_ci{tag}"] = str(rc["tqh_conformal_boot_ci95"])
        vals[f"conf_k16_tpr{tag}"] = f"{float(rc['tqh_conformal_tpr_mean']):.4f}"

    # Drift replay & diagnostics
    def _drf(scen: str, meth: str) -> pd.Series:
        return drf_df[(drf_df["scenario"] == scen) & (drf_df["method"] == meth)].iloc[0]

    vals["drift_s1_adwin_fpr"] = f"{float(_drf('Real_S1_Benign_IoT23_Shift', 'plain_adwin_retrain')['post_shift_clean_benign_fpr']):.4f}"
    vals["drift_s1_adwin_tpr"] = f"{float(_drf('Real_S1_Benign_IoT23_Shift', 'plain_adwin_retrain')['post_shift_canary_tpr']):.4f}"
    vals["drift_s1_guarded_fpr"] = f"{float(_drf('Real_S1_Benign_IoT23_Shift', 'guarded_G1_G4')['post_shift_clean_benign_fpr']):.4f}"
    vals["drift_s1_guarded_tpr"] = f"{float(_drf('Real_S1_Benign_IoT23_Shift', 'guarded_G1_G4')['post_shift_canary_tpr']):.4f}"
    vals["drift_s3_adwin_tpr"] = f"{float(_drf('Real_S3_SingleDevice_Poison', 'plain_adwin_retrain')['post_shift_canary_tpr']):.4f}"
    vals["drift_s3_guarded_tpr"] = f"{float(_drf('Real_S3_SingleDevice_Poison', 'guarded_G1_G4')['post_shift_canary_tpr']):.4f}"
    vals["drift_s4_adwin_tpr"] = f"{float(_drf('Real_S4_Coordinated_Poison', 'plain_adwin_retrain')['post_shift_canary_tpr']):.4f}"
    vals["drift_s4_guarded_tpr"] = f"{float(_drf('Real_S4_Coordinated_Poison', 'guarded_G1_G4')['post_shift_canary_tpr']):.4f}"

    sq = diag_rep["score_quantiles_k16_seed42"]
    vals["diag_tqh_ben_p50"] = f"{float(sq['test_benign_p50_p90_p99'][0]):.4f}"
    vals["diag_tqh_c2_p50"] = f"{float(sq['test_c2_p50_p90_p99'][0]):.4f}"
    vals["diag_iot_ben_p50"] = f"{float(sq['iot23_benign_p50_p90_p99'][0]):.4f}"
    vals["top_perm_features"] = ", ".join(x["feature"] for x in diag_rep["top_10_validation_permutation_features"][:4])

    # Adaptive poisoning, evasion, SlowC2Tracker, and resource model
    sub_q = adapt_df[adapt_df["compromised_devices"].isin(["1/4 (25%)", "2/4 (50%)"])]
    vals["adapt_subquorum_ratio"] = f"{float(sub_q['tau_inflation_ratio'].max()):.4f}"
    vals["adapt_max_held_ratio"] = f"{float(adapt_df[adapt_df['guard_held']]['tau_inflation_ratio'].max()):.4f}"

    r05 = evas_df[evas_df["min_goodput_kbps"] == 0.5].iloc[0]
    r200 = evas_df[evas_df["min_goodput_kbps"] == 200.0].iloc[0]
    vals["evasion_r05_bw_overhead"] = f"{float(r05['bandwidth_overhead_pct']):.2f}"
    vals["evasion_r05_delay_ms"] = f"{float(r05['min_added_delay_ms_per_pkt']):.2f}"
    vals["evasion_r05_det_prog"] = f"{float(r05['det_prob_progressive_4_8_16']):.4f}"
    vals["evasion_r200_bw_overhead"] = f"{float(r200['bandwidth_overhead_pct']):.2f}"
    vals["evasion_r200_det_prog"] = f"{float(r200['det_prob_progressive_4_8_16']):.4f}"

    t_tqh = trk_df[trk_df["split"] == "heldout_test_tqh_c2_d"].iloc[0]
    t_iot = trk_df[trk_df["split"] == "heldout_iot23_benign"].iloc[0]
    t_j70 = trk_df[trk_df["split"] == "analytical_limit_i300_j70"].iloc[0]
    vals["trk_sel_minc"] = str(int(t_tqh["min_connections"]))
    vals["trk_sel_cvt"] = f"{float(t_tqh['cv_threshold']):.2f}"
    vals["trk_test_c2_flagged"] = str(int(t_tqh["c2_pairs_flagged"]))
    vals["trk_test_c2_elig"] = str(int(t_tqh["c2_pairs_eligible"]))
    vals["trk_test_c2_recall"] = f"{float(t_tqh['c2_pair_recall']):.4f}"
    vals["trk_test_ben_flagged"] = str(int(t_tqh["benign_pairs_flagged"]))
    vals["trk_test_ben_elig"] = str(int(t_tqh["benign_pairs_eligible"]))
    vals["trk_test_ben_fpr"] = f"{float(t_tqh['benign_pair_fpr']):.4f}"
    vals["trk_iot_ben_flagged"] = str(int(t_iot["benign_pairs_flagged"]))
    vals["trk_iot_ben_elig"] = str(int(t_iot["benign_pairs_eligible"]))
    vals["trk_iot_ben_fpr"] = f"{float(t_iot['benign_pair_fpr']):.4f}"
    vals["trk_j70_recall"] = f"{float(t_j70['c2_pair_recall']):.2f}"

    c3600 = cell_df[cell_df["capture_cell"] == "D_i3600_j0"].iloc[0]
    c3600_prog = del_df[(del_df["slice"] == "cell_D_i3600_j0") & (del_df["scheme"] == "progressive_4_8_16_equal")].iloc[0]
    vals["cell_3600_auroc"] = f"{float(c3600['ae_k16_auroc']):.4f}"
    vals["cell_3600_prog_tpr"] = f"{float(c3600_prog['tpr_mean']):.4f}"

    st_sz = res_rep["struct_sizes_bytes"]
    vals["sz_flow_key"] = str(int(st_sz["flow_key"]))
    vals["sz_flow_record"] = str(int(st_sz["flow_record_N16"]))
    vals["sz_verdict_entry"] = str(int(st_sz["verdict_entry"]))
    vals["sz_early_event"] = str(int(st_sz["early_flow_event_N16"]))
    m4096 = next(x for x in res_rep["map_memory_scaling"] if int(x["max_concurrent_flows"]) == 4096)
    vals["bpf_mem_4096_mib"] = f"{float(m4096['total_bpf_memory_mib']):.3f}"

    for lr in res_rep["checkpoint_inference_latency"]:
        k = int(lr["checkpoint_k"])
        vals[f"int8_k{k}_kb"] = f"{float(lr['int8_kb']):.2f}"
        vals[f"win_int8_k{k}_p50_us"] = f"{float(lr['win_laptop_int8_p50_us']):.1f}"
        if k == 16:
            vals["rpi4_est_k16_p50_us"] = f"{float(lr['rpi4_est_int8_p50_us']):.1f}"
            vals["rpi4_est_k16_ev_s"] = f"{int(lr['rpi4_est_max_events_per_s_30pct_cpu']):,}"

    # Track A C1 final offline reproduction keys (Prompt 13 C1)
    c1_dir = ev_dir / "final_offline"
    if (c1_dir / "windows_cpu_cost.json").exists() and (c1_dir / "loco_cv.csv").exists():
        c1_cost = json.loads((c1_dir / "windows_cpu_cost.json").read_text(encoding="utf-8"))
        c1_loco = pd.read_csv(c1_dir / "loco_cv.csv")
        vals["c1_int8_k16_kb"] = f"{float(c1_cost['checkpoints']['k=16']['int8_rr_kb']):.2f}"
        vals["c1_fp32_k16_kb"] = f"{float(c1_cost['checkpoints']['k=16']['fp32_kb']):.2f}"
        vals["c1_loco_min_auroc"] = f"{float(c1_loco['auroc_k8'].min()):.4f}"
        vals["c1_loco_max_auroc"] = f"{float(c1_loco['auroc_k8'].max()):.4f}"

    # USER-REPORTED-VM values (hand-copied, provenance inside the JSON); never measured by the build machine.
    vm_path = REPO_ROOT / "demo" / "evidence" / "vm" / "vm_results_2026-12-22.json"
    if vm_path.exists():
        for k, v in json.loads(vm_path.read_text(encoding="utf-8")).items():
            if not k.startswith("_"):
                vals[k] = str(v)
    return vals


def render_template(text: str, values: Dict[str, str], is_latex: bool = False) -> str:
    def _sub(match: re.Match[str]) -> str:
        key = match.group(1).strip()
        if key in values:
            return values[key]
        what = PENDING_DESCRIPTIONS.get(key, key.replace("pending_", "").replace("_", " "))
        if is_latex:
            safe_what = what.replace("_", "\\_").replace("%", "\\%")
            return f"\\textbf{{[PENDING --- Prompt 7: {safe_what}]}}"
        return f"**[PENDING — Prompt 7: {what}]**"

    return re.sub(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}", _sub, text)


def sync_paper_figures() -> None:
    fig_dst = REPO_ROOT / "paper" / "figures"
    fig_dst.mkdir(parents=True, exist_ok=True)
    for src_dir in (REPO_ROOT / "demo" / "figures" / "real", REPO_ROOT / "demo" / "figures" / "diagrams"):
        if src_dir.exists():
            for p in src_dir.glob("*.png"):
                shutil.copy2(p, fig_dst / p.name)


def load_linux_results_keys(linux_path: Path) -> Dict[str, str]:
    """Load verified Linux experiment paper keys; strictly refuse synthetic: true manifests (Prompt 13 C3)."""
    json_path = linux_path / "results_linux.json" if linux_path.is_dir() else linux_path
    manifest_path = (linux_path / "manifest.json") if linux_path.is_dir() else (linux_path.parent / "manifest.json")
    if manifest_path.exists():
        man = json.loads(manifest_path.read_text(encoding="utf-8"))
        if bool(man.get("synthetic", False)):
            raise ValueError(f"REFUSED: {manifest_path} has synthetic=true — smoke data cannot populate paper numbers!")
    if not json_path.exists():
        raise FileNotFoundError(f"Linux results JSON not found: {json_path}")
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if bool(data.get("synthetic", False)):
        raise ValueError(f"REFUSED: {json_path} has synthetic=true — smoke data cannot populate paper numbers!")
    return {str(k): str(v) for k, v in data.get("paper_keys", {}).items()}


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Populate paper/main.md and paper/main.tex from verified results")
    parser.add_argument("--linux-results", default=None, help="Optional path to results_linux.json or results dir (refuses synthetic=true)")
    args = parser.parse_args()

    sync_paper_figures()
    values = build_values_dict()
    if args.linux_results:
        linux_keys = load_linux_results_keys(Path(args.linux_results))
        values.update(linux_keys)

    md_tpl = (REPO_ROOT / "paper" / "main.template.md").read_text(encoding="utf-8")
    md_out = render_template(md_tpl, values, is_latex=False)
    (REPO_ROOT / "paper" / "main.md").write_text(md_out, encoding="utf-8")

    tex_tpl_path = REPO_ROOT / "paper" / "main.template.tex"
    if tex_tpl_path.exists():
        tex_out = render_template(tex_tpl_path.read_text(encoding="utf-8"), values, is_latex=True)
        (REPO_ROOT / "paper" / "main.tex").write_text(tex_out, encoding="utf-8")

    unresolved = re.findall(r"\{\{[^}]+\}\}", md_out)
    if unresolved:
        raise RuntimeError(f"Unresolved placeholders in paper/main.md: {unresolved}")

    pending_cnt = md_out.count("[PENDING — Prompt 7:")
    print(f"[+] Built paper/main.md and paper/main.tex ({len(values)} data keys filled, {pending_cnt} Prompt-7 PENDING markers)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
