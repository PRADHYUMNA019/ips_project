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


def compare_flows(
    pcap_flows: List[Dict[str, Any]],
    kernel_events: List[Dict[str, Any]],
    early_n: int = 16,
) -> Dict[str, Any]:
    """
    Match offline pcap flows and kernel EARLY_FLOW events by canonical 5-tuple
    across all progressive checkpoints (e.g. k in [4, 8, 16]) and compute
    size/direction exact-match rates and IAT error quantiles overall and per checkpoint.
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
    iat_diffs_us: List[float] = []
    vec_max_diffs: List[float] = []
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

            k_iats = [int(x) for x in ke.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            p_iats = [int(x) for x in pf.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            min_len = min(len(k_iats), len(p_iats))
            for i in range(min_len):
                diff_us = abs(k_iats[i] - p_iats[i]) / 1000.0
                iat_diffs_us.append(diff_us)
                c_stat["iat_diffs_us"].append(diff_us)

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
        "per_checkpoint": per_checkpoint_summary,
        "passed": (
            matched_pairs > 0 and size_match_rate == 1.0 and dir_match_rate == 1.0 and iat_p99 <= 1000.0  # within 1 ms (1000 us) p99
        ),
    }


def write_equivalence_report(metrics: Dict[str, Any], out_md_path: str):
    """Write human-readable equivalence report to Markdown and JSON."""
    os.makedirs(os.path.dirname(os.path.abspath(out_md_path)), exist_ok=True)
    status_str = "PASS" if metrics["passed"] else "FAIL"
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
        "",
    ]
    with open(out_md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    json_path = os.path.splitext(out_md_path)[0] + ".json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)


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
    args = parser.parse_args()
    early_n = int(args.early_n) if args.early_n is not None else resolve_default_early_n()

    pcap_flows = extract_raw_pcap_flows(args.pcap, early_n=early_n)
    kernel_events = load_kernel_events_jsonl(args.events)
    metrics = compare_flows(pcap_flows, kernel_events, early_n=early_n)
    write_equivalence_report(metrics, args.out)
    print(f"[+] Equivalence report written to {args.out}: {'PASS' if metrics['passed'] else 'FAIL'}")
    if not metrics["passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
