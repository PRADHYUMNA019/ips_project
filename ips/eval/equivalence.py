#!/usr/bin/env python3
"""
ips/eval/equivalence.py — Kernel-vs-Offline Feature Equivalence Verifier (N6, WP6).

Compares early-flow records extracted offline by ips/offline/pcap_to_flows.py
against EARLY_FLOW events emitted by the XDP fast path (ebpf/ips_engine.c)
recorded as JSONL during the same capture.

Reports:
  - Flow matching rate by canonical 5-tuple (ip_a, port_a, ip_b, port_b, proto)
  - Exact-match rate for sizes[0..N-1] (must be 100% on non-fragmented flows)
  - Exact-match rate for dirs[0..N-1] (must be 100% when attached to both v-lan-gw and v-wan-gw)
  - IAT absolute difference distribution (p50, p95, p99 in microseconds)
  - Normalized feature vector max absolute difference

Usage:
  python ips/eval/equivalence.py --pcap capture.pcap --events events.jsonl --out results/equivalence/report.md
"""

import os
import sys
import json
import math
import argparse
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple
import numpy as np

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_DIR)

from ips.features import build_early_vector
from ips.offline.pcap_to_flows import canonical_flow_key, _default_flow_idle_s


def load_kernel_events_jsonl(jsonl_path: str) -> List[Dict[str, Any]]:
    """Load kernel EARLY_FLOW events from a JSONL file."""
    events = []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get("event_type", "EARLY_FLOW") == "EARLY_FLOW" or "sizes" in obj:
                events.append(obj)
    return events


def extract_raw_pcap_flows(
    pcap_path: str, early_n: int = 12, lan_prefix: str = "10.0.1.", flow_idle_s: Optional[float] = None
) -> List[Dict[str, Any]]:
    """
    Parse a pcap using the exact same rules as pcap_to_flows.py / ebpf/ips_engine.c, returning raw
    sizes, dirs, and iat_ns alongside canonical keys for direct comparison with kernel events.
    """
    import dpkt
    import socket

    idle_limit_s = _default_flow_idle_s() if flow_idle_s is None else float(flow_idle_s)
    active: Dict[Tuple[str, int, str, int, str], Dict[str, Any]] = {}
    completed: List[Dict[str, Any]] = []

    with open(pcap_path, "rb") as f:
        try:
            reader = dpkt.pcap.Reader(f)
        except Exception:
            f.seek(0)
            reader = dpkt.pcapng.Reader(f)

        for ts, buf in reader:
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP):
                    continue
                ip = eth.data
                src_ip = socket.inet_ntoa(ip.src)
                dst_ip = socket.inet_ntoa(ip.dst)
                tcp_flags = 0

                if isinstance(ip.data, dpkt.tcp.TCP):
                    l4 = ip.data
                    proto = "TCP"
                    sport, dport = int(l4.sport), int(l4.dport)
                    ip_tot_len = int(getattr(ip, "len", 0))
                    hdr_len = int(getattr(ip, "hl", 5)) * 4 + int(getattr(l4, "off", 5)) * 4
                    payload_len = (ip_tot_len - hdr_len) if ip_tot_len >= hdr_len else len(l4.data)
                    tcp_flags = int(l4.flags)
                    is_syn = bool(tcp_flags & dpkt.tcp.TH_SYN) and not bool(tcp_flags & dpkt.tcp.TH_ACK)
                elif isinstance(ip.data, dpkt.udp.UDP):
                    l4 = ip.data
                    proto = "UDP"
                    sport, dport = int(l4.sport), int(l4.dport)
                    udp_ulen = int(getattr(l4, "ulen", 0))
                    payload_len = (udp_ulen - 8) if udp_ulen >= 8 else len(l4.data)
                    is_syn = False
                else:
                    continue

                ckey = canonical_flow_key(src_ip, sport, dst_ip, dport, proto)
                if ckey in active:
                    cur = active[ckey]
                    reinit = False
                    if is_syn and ((cur["flags_seen"] & 0x05) != 0 or len(cur["sizes"]) > 0):
                        reinit = True
                    elif idle_limit_s > 0.0 and (float(ts) - cur["last_seen_ts"]) > idle_limit_s:
                        reinit = True
                    if reinit:
                        old_f = active.pop(ckey)
                        if len(old_f["sizes"]) > 0:
                            completed.append(old_f)

                if ckey not in active:
                    active[ckey] = {
                        "ip_a": ckey[0],
                        "port_a": ckey[1],
                        "ip_b": ckey[2],
                        "port_b": ckey[3],
                        "proto": ckey[4],
                        "last_seen_ts": float(ts),
                        "flags_seen": 0,
                        "sizes": [],
                        "dirs": [],
                        "timestamps_ns": [],
                    }

                flow = active[ckey]
                flow["last_seen_ts"] = float(ts)
                flow["flags_seen"] |= tcp_flags
                if payload_len > 0 and len(flow["sizes"]) < early_n:
                    direction = 0 if src_ip.startswith(lan_prefix) else 1
                    flow["sizes"].append(int(payload_len))
                    flow["dirs"].append(int(direction))
                    flow["timestamps_ns"].append(int(round(ts * 1e9)))
            except Exception:
                continue

    for _ckey, flow in active.items():
        if len(flow["sizes"]) > 0:
            completed.append(flow)

    for flow in completed:
        ts_ns = flow["timestamps_ns"]
        flow["iat_ns"] = [max(0, ts_ns[i] - ts_ns[i - 1]) for i in range(1, len(ts_ns))]
        flow["valid_len"] = len(flow["sizes"])
    return completed


def _scaled_log_iat(iat_us: float) -> float:
    """Canonical log10(1 + iat_us) / 7.0 clipped to [0, 1.5] (matches ips/features.py:132-134)."""
    return min(1.5, math.log10(1.0 + max(0.0, float(iat_us))) / 7.0)


def compare_flows(
    pcap_flows: List[Dict[str, Any]],
    kernel_events: List[Dict[str, Any]],
    early_n: int = 16,
) -> Dict[str, Any]:
    """
    Match offline pcap flows and kernel EARLY_FLOW events by canonical 5-tuple
    across all progressive checkpoints (e.g. k in [4, 8, 16]) and compute
    size/direction exact-match rates, IAT error quantiles, and skew diagnostics.
    """
    pcap_by_key = defaultdict(list)
    for pf in pcap_flows:
        ckey = canonical_flow_key(pf["ip_a"], pf["port_a"], pf["ip_b"], pf["port_b"], pf["proto"])
        pcap_by_key[ckey].append(pf)

    kern_by_key = defaultdict(list)
    for ke in kernel_events:
        ckey = canonical_flow_key(ke["ip_a"], ke["port_a"], ke["ip_b"], ke["port_b"], ke["proto"])
        kern_by_key[ckey].append(ke)

    matched_pairs = 0
    size_exact_matches = 0
    dir_exact_matches = 0
    first_packet_disagreements = 0
    iat_diffs_us: List[float] = []
    signed_diffs_us: List[float] = []
    vec_max_diffs: List[float] = []
    pos_diffs_us: Dict[int, List[float]] = defaultdict(list)
    pair_records: List[Dict[str, Any]] = []
    per_ckpt_stats: Dict[int, Dict[str, Any]] = defaultdict(lambda: {"matched": 0, "size_ok": 0, "dir_ok": 0, "iat_diffs_us": []})

    for ckey, k_list in kern_by_key.items():
        p_list = pcap_by_key.get(ckey, [])
        if not p_list:
            continue
        inst_idx = 0
        prev_vlen = 0
        for ke in k_list:
            k_vlen = int(ke.get("valid_len", len(ke.get("sizes", []))))
            k_vlen = min(k_vlen, early_n)
            # If valid_len resets/decreases, advance to next flow instance on this 5-tuple
            if prev_vlen > 0 and k_vlen <= prev_vlen and (inst_idx + 1) < len(p_list):
                inst_idx += 1
            prev_vlen = k_vlen

            if inst_idx >= len(p_list):
                break
            pf = p_list[inst_idx]
            matched_pairs += 1
            c_stat = per_ckpt_stats[k_vlen]
            c_stat["matched"] += 1

            k_sizes = [int(x) for x in ke["sizes"][:k_vlen]]
            p_sizes = [int(x) for x in pf["sizes"][:k_vlen]]
            if k_sizes == p_sizes:
                size_exact_matches += 1
                c_stat["size_ok"] += 1

            k_dirs = [int(x) for x in ke["dirs"][:k_vlen]]
            p_dirs = [int(x) for x in pf["dirs"][:k_vlen]]
            if k_dirs == p_dirs:
                dir_exact_matches += 1
                c_stat["dir_ok"] += 1

            if k_sizes and p_sizes and (k_sizes[0] != p_sizes[0] or k_dirs[0] != p_dirs[0]):
                first_packet_disagreements += 1

            flow_label = f"{ckey[0]}:{ckey[1]}<->{ckey[2]}:{ckey[3]}/{ckey[4]}#{inst_idx}@k={k_vlen}"
            k_iats = [int(x) for x in ke.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            p_iats = [int(x) for x in pf.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            min_len = min(len(k_iats), len(p_iats))
            for i in range(min_len):
                k_us = float(k_iats[i]) / 1000.0
                p_us = float(p_iats[i]) / 1000.0
                signed_us = k_us - p_us
                diff_us = abs(signed_us)
                feat_diff = abs(_scaled_log_iat(k_us) - _scaled_log_iat(p_us))
                d_prev = k_dirs[i] if i < len(k_dirs) else -1
                d_curr = k_dirs[i + 1] if (i + 1) < len(k_dirs) else -1
                d_trans = f"{d_prev}->{d_curr}" if (d_prev >= 0 and d_curr >= 0) else "unknown"

                iat_diffs_us.append(diff_us)
                signed_diffs_us.append(signed_us)
                c_stat["iat_diffs_us"].append(diff_us)
                pos_diffs_us[i + 1].append(diff_us)
                pair_records.append(
                    {
                        "flow": flow_label,
                        "checkpoint_valid_len": k_vlen,
                        "position": i + 1,
                        "dir_transition": d_trans,
                        "kernel_iat_us": round(k_us, 3),
                        "pcap_iat_us": round(p_us, 3),
                        "abs_diff_us": round(diff_us, 3),
                        "signed_diff_us": round(signed_us, 3),
                        "log_iat_feat_diff": round(feat_diff, 6),
                        "ref_min_iat_us": round(min(k_us, p_us), 3),
                    }
                )

            k_vec = build_early_vector(k_sizes, k_dirs, [x / 1e6 for x in k_iats], early_n=k_vlen)
            p_vec = build_early_vector(p_sizes, p_dirs, [x / 1e6 for x in p_iats], early_n=k_vlen)
            vec_max_diffs.append(float(np.max(np.abs(k_vec - p_vec))))

    size_match_rate = (size_exact_matches / matched_pairs) if matched_pairs > 0 else 0.0
    dir_match_rate = (dir_exact_matches / matched_pairs) if matched_pairs > 0 else 0.0

    if iat_diffs_us:
        arr = np.array(iat_diffs_us, dtype=np.float64)
        iat_p50 = float(np.percentile(arr, 50))
        iat_p95 = float(np.percentile(arr, 95))
        iat_p99 = float(np.percentile(arr, 99))
        iat_max = float(np.max(arr))
    else:
        iat_p50 = iat_p95 = iat_p99 = iat_max = 0.0

    per_checkpoint_summary = {}
    for k_vlen, st in sorted(per_ckpt_stats.items()):
        m = st["matched"]
        c_iats = np.array(st["iat_diffs_us"], dtype=np.float64) if st["iat_diffs_us"] else np.zeros(1)
        per_checkpoint_summary[str(k_vlen)] = {
            "matched_events": m,
            "size_exact_match_rate": (st["size_ok"] / m) if m > 0 else 0.0,
            "dir_exact_match_rate": (st["dir_ok"] / m) if m > 0 else 0.0,
            "iat_diff_p99_us": float(np.percentile(c_iats, 99)) if st["iat_diffs_us"] else 0.0,
        }

    # Diagnostics (Prompt 11 Item 4b)
    per_position = []
    for pos in range(1, max(1, early_n)):
        vals = pos_diffs_us.get(pos, [])
        if vals:
            pa = np.array(vals, dtype=np.float64)
            per_position.append(
                {
                    "position": pos,
                    "count": len(vals),
                    "p50_us": round(float(np.percentile(pa, 50)), 3),
                    "p95_us": round(float(np.percentile(pa, 95)), 3),
                    "max_us": round(float(np.max(pa)), 3),
                }
            )
        else:
            per_position.append({"position": pos, "count": 0, "p50_us": 0.0, "p95_us": 0.0, "max_us": 0.0})

    worst_10_pairs = sorted(pair_records, key=lambda r: (-r["log_iat_feat_diff"], -r["abs_diff_us"]))[:10]

    bin_specs = [
        ("<100us", 0.0, 100.0),
        ("100us-1ms", 100.0, 1000.0),
        ("1-10ms", 1000.0, 10000.0),
        (">10ms", 10000.0, float("inf")),
    ]
    magnitude_bins: Dict[str, Dict[str, Any]] = {}
    for b_name, lo, hi in bin_specs:
        sub = [r for r in pair_records if lo <= r["ref_min_iat_us"] < hi]
        if sub:
            ad = np.array([r["abs_diff_us"] for r in sub], dtype=np.float64)
            fd = np.array([r["log_iat_feat_diff"] for r in sub], dtype=np.float64)
            magnitude_bins[b_name] = {
                "count": len(sub),
                "abs_diff_p50_us": round(float(np.percentile(ad, 50)), 3),
                "abs_diff_p95_us": round(float(np.percentile(ad, 95)), 3),
                "log_feat_diff_p95": round(float(np.percentile(fd, 95)), 6),
                "log_feat_diff_max": round(float(np.max(fd)), 6),
            }
        else:
            magnitude_bins[b_name] = {
                "count": 0,
                "abs_diff_p50_us": 0.0,
                "abs_diff_p95_us": 0.0,
                "log_feat_diff_p95": 0.0,
                "log_feat_diff_max": 0.0,
            }

    if signed_diffs_us:
        sa = np.array(signed_diffs_us, dtype=np.float64)
        signed_summary: Dict[str, Any] = {
            "count": len(signed_diffs_us),
            "mean_us": round(float(np.mean(sa)), 3),
            "median_us": round(float(np.median(sa)), 3),
            "std_us": round(float(np.std(sa)), 3),
            "p05_us": round(float(np.percentile(sa, 5)), 3),
            "p95_us": round(float(np.percentile(sa, 95)), 3),
            "frac_positive": round(float(np.mean(sa > 0)), 4),
            "frac_negative": round(float(np.mean(sa < 0)), 4),
        }
    else:
        signed_summary = {
            "count": 0,
            "mean_us": 0.0,
            "median_us": 0.0,
            "std_us": 0.0,
            "p05_us": 0.0,
            "p95_us": 0.0,
            "frac_positive": 0.0,
            "frac_negative": 0.0,
        }

    by_trans: Dict[str, Dict[str, float]] = {}
    for label, pred in (
        ("same_dir", lambda dt: dt in ("0->0", "1->1")),
        ("dir_0_to_1", lambda dt: dt == "0->1"),
        ("dir_1_to_0", lambda dt: dt == "1->0"),
    ):
        vals_t = [r["signed_diff_us"] for r in pair_records if pred(r["dir_transition"])]
        if vals_t:
            ta = np.array(vals_t, dtype=np.float64)
            by_trans[label] = {
                "count": float(len(vals_t)),
                "median_signed_us": round(float(np.median(ta)), 3),
                "p95_abs_us": round(float(np.percentile(np.abs(ta), 95)), 3),
            }
        else:
            by_trans[label] = {"count": 0.0, "median_signed_us": 0.0, "p95_abs_us": 0.0}
    signed_summary["by_dir_transition"] = by_trans

    diag_flags: List[str] = []
    b_small = magnitude_bins["<100us"]
    b_large = magnitude_bins[">10ms"]
    if (
        b_small["count"] > 0
        and b_small["abs_diff_p50_us"] >= 200.0
        and b_small["log_feat_diff_max"] >= 0.05
        and (b_large["count"] == 0 or b_large["log_feat_diff_max"] < 0.05)
    ):
        diag_flags.append("systematic skew on small gaps")
    if first_packet_disagreements > 0:
        diag_flags.append("first-packet disagreement between kernel and pcap")

    ge_100_diffs = [r["log_iat_feat_diff"] for r in pair_records if r["ref_min_iat_us"] >= 100.0]
    secondary_ge_100 = float(max(ge_100_diffs)) if ge_100_diffs else 0.0

    diagnostics = {
        "first_packet_disagreement_count": first_packet_disagreements,
        "flags": diag_flags,
        "per_position": per_position,
        "worst_10_pairs": worst_10_pairs,
        "magnitude_bins": magnitude_bins,
        "signed_diff_summary": signed_summary,
    }

    return {
        "pcap_flow_count": len(pcap_flows),
        "kernel_event_count": len(kernel_events),
        "matched_flows": matched_pairs,
        "size_exact_match_rate": size_match_rate,
        "dir_exact_match_rate": dir_match_rate,
        "iat_diff_p50_us": iat_p50,
        "iat_diff_p95_us": iat_p95,
        "iat_diff_p99_us": iat_p99,
        "iat_diff_max_us": iat_max,
        "feature_vec_max_abs_diff": float(np.max(vec_max_diffs)) if vec_max_diffs else 0.0,
        "secondary_log_iat_max_diff_ge_100us": round(secondary_ge_100, 6),
        "per_checkpoint": per_checkpoint_summary,
        "diagnostics": diagnostics,
        "passed": (
            matched_pairs > 0 and size_match_rate == 1.0 and dir_match_rate == 1.0 and iat_p99 <= 1000.0  # within 1 ms (1000 us) p99
        ),
    }


def write_diagnostics_artifacts(
    metrics: Dict[str, Any],
    out_dir: str,
    smoke_watermark: bool = False,
) -> Tuple[str, str]:
    """Write diagnostics.json and diagnostics.png alongside the equivalence report (Prompt 11 Item 4b)."""
    os.makedirs(out_dir, exist_ok=True)
    diag = metrics.get("diagnostics", {})
    diag_payload = {
        "passed_preregistered": bool(metrics.get("passed", False)),
        "matched_flows": metrics.get("matched_flows", 0),
        "feature_vec_max_abs_diff": metrics.get("feature_vec_max_abs_diff", 0.0),
        "secondary_log_iat_max_diff_ge_100us": metrics.get("secondary_log_iat_max_diff_ge_100us", 0.0),
        "data_label": "SYNTHETIC SMOKE (pipeline demonstration only)" if smoke_watermark else "EQUIVALENCE DIAGNOSTICS",
        **diag,
    }
    diag_json_path = os.path.join(out_dir, "diagnostics.json")
    with open(diag_json_path, "w", encoding="utf-8") as f:
        json.dump(diag_payload, f, indent=2)

    diag_png_path = os.path.join(out_dir, "diagnostics.png")
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, axes = plt.subplots(2, 2, figsize=(11, 8))
        pos_list = diag.get("per_position", [])
        xs = [p["position"] for p in pos_list]
        axes[0, 0].plot(xs, [p["p50_us"] for p in pos_list], marker="o", label="p50 (us)")
        axes[0, 0].plot(xs, [p["p95_us"] for p in pos_list], marker="s", label="p95 (us)")
        axes[0, 0].plot(xs, [p["max_us"] for p in pos_list], marker="^", label="max (us)")
        axes[0, 0].set_title("Per-Position |IAT_kernel - IAT_pcap|")
        axes[0, 0].set_xlabel("IAT Position (1..N-1)")
        axes[0, 0].set_ylabel("Abs Diff (us)")
        axes[0, 0].legend(fontsize=8)

        mb = diag.get("magnitude_bins", {})
        b_names = ["<100us", "100us-1ms", "1-10ms", ">10ms"]
        b_vals = [mb.get(k, {}).get("log_feat_diff_max", 0.0) for k in b_names]
        axes[0, 1].bar(b_names, b_vals, color="#2b6cb0")
        axes[0, 1].axhline(0.05, color="red", linestyle="--", linewidth=1.0, label="0.05 target")
        axes[0, 1].set_title("Max Normalized log-IAT Diff by True IAT Bin")
        axes[0, 1].set_ylabel("|Δ log10(1+IAT)/7|")
        axes[0, 1].legend(fontsize=8)

        sd = diag.get("signed_diff_summary", {})
        bt = sd.get("by_dir_transition", {})
        t_labels = ["same_dir", "dir_0_to_1", "dir_1_to_0"]
        t_meds = [bt.get(k, {}).get("median_signed_us", 0.0) for k in t_labels]
        axes[1, 0].bar(t_labels, t_meds, color="#2f855a")
        axes[1, 0].axhline(0.0, color="black", linewidth=0.8)
        axes[1, 0].set_title("Median Signed (IAT_kernel - IAT_pcap) by Dir Flip")
        axes[1, 0].set_ylabel("Signed Diff (us)")

        worst = diag.get("worst_10_pairs", [])
        if worst:
            axes[1, 1].scatter(
                [max(0.1, w["ref_min_iat_us"]) for w in worst],
                [w["log_iat_feat_diff"] for w in worst],
                color="#c53030",
            )
            axes[1, 1].set_xscale("log")
        axes[1, 1].axhline(0.05, color="red", linestyle="--", linewidth=1.0)
        axes[1, 1].set_title("Worst-10 Pairs: Feature Diff vs Min IAT (us)")
        axes[1, 1].set_xlabel("min(IAT_kernel, IAT_pcap) [us, log]")
        axes[1, 1].set_ylabel("|Δ log10(1+IAT)/7|")

        if smoke_watermark:
            fig.text(
                0.5,
                0.5,
                "SYNTHETIC SMOKE DATA — NOT A RESULT",
                fontsize=20,
                color="gray",
                alpha=0.35,
                ha="center",
                va="center",
                rotation=25,
                weight="bold",
            )

        fig.tight_layout()
        fig.savefig(diag_png_path, dpi=140)
        plt.close(fig)
    except Exception as exc:
        print(f"[!] Warning: failed to render {diag_png_path}: {exc}", file=sys.stderr)

    return diag_json_path, diag_png_path


def write_equivalence_report(
    metrics: Dict[str, Any],
    out_md_path: str,
    smoke_watermark: bool = False,
):
    """Write human-readable equivalence report to Markdown, JSON, diagnostics.json, and diagnostics.png."""
    abs_md = os.path.abspath(out_md_path)
    out_dir = os.path.dirname(abs_md)
    os.makedirs(out_dir, exist_ok=True)
    status_str = "PASS" if metrics["passed"] else "FAIL"
    sec_val = float(metrics.get("secondary_log_iat_max_diff_ge_100us", 0.0))
    diag = metrics.get("diagnostics", {})
    flags_str = ", ".join(diag.get("flags", [])) if diag.get("flags") else "none"
    sd = diag.get("signed_diff_summary", {})

    lines = [
        "# Kernel-vs-Offline Feature Equivalence Report (N6)",
        "",
        f"- **Overall Status**: **{status_str}**",
        f"- **Offline Pcap Flows**: {metrics['pcap_flow_count']}",
        f"- **Kernel `EARLY_FLOW` Events**: {metrics['kernel_event_count']}",
        f"- **Matched Canonical Flows**: {metrics['matched_flows']}",
        "",
        "## Equivalence Metrics",
        "",
        "| Metric | Value | Target |",
        "|--------|-------|--------|",
        f"| `sizes[0..N-1]` Exact Match Rate | {metrics['size_exact_match_rate'] * 100:.2f}% | 100.00% |",
        f"| `dirs[0..N-1]` Exact Match Rate | {metrics['dir_exact_match_rate'] * 100:.2f}% | 100.00% |",
        f"| `|IAT_kernel - IAT_pcap|` p50 | {metrics['iat_diff_p50_us']:.2f} us | < 200 us |",
        f"| `|IAT_kernel - IAT_pcap|` p95 | {metrics['iat_diff_p95_us']:.2f} us | < 500 us |",
        f"| `|IAT_kernel - IAT_pcap|` p99 | {metrics['iat_diff_p99_us']:.2f} us | < 1000 us |",
        f"| Max Normalized Feature Vector Diff | {metrics['feature_vec_max_abs_diff']:.6f} | < 0.05 |",
        f"| Secondary `log_iat` Max Diff (excluding gaps < 100 us) | {sec_val:.6f} | exploratory |",
        "",
        "> **Disclosure**: secondary metric added after seeing the VM result; the pre-registered pass/fail criterion is unchanged"
        + (" and currently FAILS." if not metrics["passed"] else "."),
        "",
        "## Timing & Feature-Skew Diagnostics (Prompt 11 Item 4b)",
        "",
        f"- **First-Packet Disagreement Count**: {diag.get('first_packet_disagreement_count', 0)}",
        f"- **Automated Diagnostic Flags**: `{flags_str}`",
        f"- **Signed (`IAT_kernel - IAT_pcap`)**: mean={sd.get('mean_us', 0.0):.2f} us, "
        f"median={sd.get('median_us', 0.0):.2f} us, p05={sd.get('p05_us', 0.0):.2f} us, p95={sd.get('p95_us', 0.0):.2f} us",
        "",
        "### Feature Difference Binned by True IAT Magnitude (`min(kernel, pcap)`)",
        "",
        "| IAT Magnitude Bin | Count | `|ΔIAT|` p50 (us) | `|ΔIAT|` p95 (us) | Max `|Δ log_iat|` |",
        "|-------------------|-------|-------------------|-------------------|-------------------|",
    ]
    for b_name in ("<100us", "100us-1ms", "1-10ms", ">10ms"):
        b_row = diag.get("magnitude_bins", {}).get(b_name, {})
        lines.append(
            f"| `{b_name}` | {b_row.get('count', 0)} | {b_row.get('abs_diff_p50_us', 0.0):.2f} | "
            f"{b_row.get('abs_diff_p95_us', 0.0):.2f} | {b_row.get('log_feat_diff_max', 0.0):.6f} |"
        )

    lines.extend(
        [
            "",
            "### Per-Position IAT Difference (`1..N-1`)",
            "",
            "| Position | Count | p50 (us) | p95 (us) | max (us) |",
            "|----------|-------|----------|----------|----------|",
        ]
    )
    for p_row in diag.get("per_position", []):
        if p_row.get("count", 0) > 0:
            lines.append(
                f"| {p_row['position']} | {p_row['count']} | {p_row['p50_us']:.2f} | {p_row['p95_us']:.2f} | {p_row['max_us']:.2f} |"
            )

    lines.extend(
        [
            "",
            "### Worst 10 `(flow, position)` Pairs",
            "",
            "| Flow | Pos | Dir | Kernel IAT (us) | Pcap IAT (us) | Signed Diff (us) | `|Δ log_iat|` |",
            "|------|-----|-----|-----------------|---------------|------------------|---------------|",
        ]
    )
    for w in diag.get("worst_10_pairs", []):
        lines.append(
            f"| `{w['flow']}` | {w['position']} | `{w['dir_transition']}` | {w['kernel_iat_us']:.2f} | "
            f"{w['pcap_iat_us']:.2f} | {w['signed_diff_us']:+.2f} | {w['log_iat_feat_diff']:.6f} |"
        )
    lines.append("")

    with open(abs_md, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    json_path = os.path.splitext(abs_md)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    write_diagnostics_artifacts(metrics, out_dir, smoke_watermark=smoke_watermark)


def resolve_default_early_n() -> int:
    """Resolve default early_n from configs/system.yaml (fallback 16)."""
    try:
        from ips.engine.schema import load_system_config

        cfg = load_system_config()
        return int(cfg.get("system", {}).get("early_n", 16))
    except Exception:
        return 16


def main():
    parser = argparse.ArgumentParser(description="Verify kernel-vs-offline feature equivalence")
    parser.add_argument("--pcap", required=True, help="Path to pcap file")
    parser.add_argument("--events", required=True, help="Path to kernel EARLY_FLOW JSONL file")
    parser.add_argument("--early-n", type=int, default=None, help="Early-packet cutoff (defaults to configs/system.yaml)")
    parser.add_argument("--out", default=os.path.join(REPO_DIR, "results", "equivalence", "report.md"))
    parser.add_argument("--smoke-watermark", action="store_true", help="Stamp diagnostics.png with SYNTHETIC SMOKE watermark")
    args = parser.parse_args()
    early_n = int(args.early_n) if args.early_n is not None else resolve_default_early_n()

    pcap_flows = extract_raw_pcap_flows(args.pcap, early_n=early_n)
    kernel_events = load_kernel_events_jsonl(args.events)
    metrics = compare_flows(pcap_flows, kernel_events, early_n=early_n)
    write_equivalence_report(metrics, args.out, smoke_watermark=bool(args.smoke_watermark))
    print(f"[+] Equivalence report written to {args.out}: {'PASS' if metrics['passed'] else 'FAIL'}")
    if not metrics["passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
