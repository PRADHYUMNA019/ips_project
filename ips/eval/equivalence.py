#!/usr/bin/env python3
"""
ips/eval/equivalence.py — Kernel-vs-Offline Feature Equivalence Verifier (N6, WP6, Prompt 15).

Compares early-flow records extracted offline from one or more pcaps against EARLY_FLOW
events emitted by the XDP fast path (ebpf/ips_engine.c) recorded as JSONL during the
same capture.

Supports:
  - Single-pcap legacy mode (`--pcap equiv_capture.pcap`)
  - Multi-pcap ingress-only merge (`--pcap lan_in.pcap --pcap wan_in.pcap` or comma-separated),
    merging packets by exact nanosecond timestamp (handling Decimal nanosecond pcaps cleanly)
    with stable tie ordering, explicit cross-interface duplicate-segment handling, per-interface
    counts, and SHA-256 provenance.
  - Full mismatch forensics (never dropping or relabeling mismatched flows):
      * results/equivalence/mismatches.csv (every size/dir mismatch classified REORDERING/MISSING/EXTRA/OTHER)
      * results/equivalence/one_sided_flows.csv (flows seen only in kernel or only in pcap)
      * Worst-10 overall and non-IAT feature component differences
      * Per-flow ordering diagnostics and >1 ms signed outliers tagged by interface and direction

Pre-registered pass/fail thresholds (UNCHANGED):
  - matched_flows > 0 and offline flows >= min_flows (40 in live S6)
  - sizes exact match == 100.00%
  - dirs exact match == 100.00%
  - first_packet_disagreement_count == 0
  - |IAT_kernel - IAT_pcap| p50 < 200 us, p95 < 500 us, p99 < 1000 us
  - feature_vec_max_abs_diff < 0.05
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import socket
import sys
from collections import Counter, defaultdict
from decimal import Decimal
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, REPO_DIR)

from ips.features import build_early_vector, build_valid_mask_matrix, get_feature_names
from ips.offline.pcap_to_flows import _default_flow_idle_s, canonical_flow_key

CROSS_IFACE_DUP_RULE = (
    "Same-interface TCP retransmissions are always kept (matching XDP). "
    "Only when the exact same TCP segment (src_ip, sport, dst_ip, dport, seq, ack, flags, payload_len) "
    "or IPv4 UDP datagram with non-zero ip_id appears on TWO DISTINCT ingress interfaces is the second "
    "copy dropped, retaining the packet on the interface where XDP observes ingress first "
    "(lan for LAN-sourced traffic, wan for WAN-sourced traffic; earliest timestamp as tiebreak)."
)


def _ts_to_ns(ts: Any) -> int:
    """Convert dpkt packet timestamp (Decimal for nano pcaps, float for micro pcaps) to exact integer ns."""
    if isinstance(ts, Decimal):
        return int((ts * Decimal(1_000_000_000)).to_integral_value())
    sec = int(ts)
    frac_ns = int(round((float(ts) - sec) * 1_000_000_000.0))
    return sec * 1_000_000_000 + frac_ns


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_pcap_spec(raw_spec: str, idx: int, total: int) -> Tuple[str, str]:
    """Parse an optional 'iface:path' spec or infer source interface from filename."""
    # Avoid splitting Windows drive letters like C:\...
    if ":" in raw_spec and not (len(raw_spec) >= 2 and raw_spec[1] == ":" and raw_spec[0].isalpha()):
        prefix, rest = raw_spec.split(":", 1)
        if prefix.lower() in ("lan", "wan", "legacy"):
            return prefix.lower(), rest
    base = os.path.basename(raw_spec).lower()
    if "lan_in" in base or "v-lan" in base or base.startswith("lan"):
        return "lan", raw_spec
    if "wan_in" in base or "v-wan" in base or base.startswith("wan"):
        return "wan", raw_spec
    if total == 1:
        return "legacy", raw_spec
    return f"pcap_{idx}", raw_spec


def normalize_pcap_args(raw_pcaps: Sequence[str]) -> List[str]:
    """Flatten repeated and/or comma-separated --pcap CLI arguments while preserving order."""
    out: List[str] = []
    for item in raw_pcaps:
        for part in str(item).split(","):
            s = part.strip()
            if s:
                out.append(s)
    return out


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


def extract_raw_pcap_flows_from_pcaps(
    pcap_paths: Sequence[str],
    early_n: int = 12,
    lan_prefix: str = "10.0.1.",
    flow_idle_s: Optional[float] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Parse one or more pcaps, merge IPv4 TCP/UDP packets by exact nanosecond timestamp
    (stable sort preserving capture order on ties), apply the explicit cross-interface
    duplicate-segment rule when merging multiple interfaces, and build canonical early flows.

    Returns (completed_flows, capture_info).
    """
    import dpkt

    specs = [_parse_pcap_spec(p, i, len(pcap_paths)) for i, p in enumerate(pcap_paths)]
    idle_limit_s = _default_flow_idle_s() if flow_idle_s is None else float(flow_idle_s)

    merged_packets: List[Dict[str, Any]] = []
    provenance: List[Dict[str, Any]] = []
    per_iface_counts: Dict[str, Dict[str, int]] = {}

    for src_order, (iface_tag, p_path) in enumerate(specs):
        raw_pkts = 0
        tcp_udp_pkts = 0
        payload_pkts = 0
        frags_skipped = 0
        parse_errors = 0

        with open(p_path, "rb") as f:
            try:
                reader: Any = dpkt.pcap.Reader(f)
            except Exception:
                f.seek(0)
                reader = dpkt.pcapng.Reader(f)

            for pkt_idx, (ts, buf) in enumerate(reader):
                raw_pkts += 1
                try:
                    ts_ns = _ts_to_ns(ts)
                    eth = dpkt.ethernet.Ethernet(buf)
                    eth_data = eth.data
                    while hasattr(eth_data, "data") and type(eth_data).__name__ in ("VLANtag8021Q", "Dot1Q"):
                        eth_data = eth_data.data
                    if not isinstance(eth_data, dpkt.ip.IP):
                        continue
                    ip = eth_data
                    frag_bytes = int(getattr(ip, "offset", 0))
                    raw_foff = int(getattr(ip, "_flags_offset", 0)) & 0x1FFF
                    if frag_bytes > 0 or raw_foff > 0:
                        frags_skipped += 1
                        continue

                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                    ip_id = int(getattr(ip, "id", 0))
                    tcp_flags = 0
                    tcp_seq = 0
                    tcp_ack = 0

                    if isinstance(ip.data, dpkt.tcp.TCP):
                        l4 = ip.data
                        proto = "TCP"
                        sport, dport = int(l4.sport), int(l4.dport)
                        ip_tot_len = int(getattr(ip, "len", 0))
                        hdr_len = int(getattr(ip, "hl", 5)) * 4 + int(getattr(l4, "off", 5)) * 4
                        payload_len = (ip_tot_len - hdr_len) if ip_tot_len >= hdr_len else len(l4.data)
                        tcp_flags = int(l4.flags)
                        tcp_seq = int(getattr(l4, "seq", 0))
                        tcp_ack = int(getattr(l4, "ack", 0))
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

                    tcp_udp_pkts += 1
                    if payload_len > 0:
                        payload_pkts += 1
                    merged_packets.append(
                        {
                            "ts_ns": ts_ns,
                            "ts_s": ts_ns / 1e9,
                            "source_order": src_order,
                            "pkt_idx": pkt_idx,
                            "source_iface": iface_tag,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "sport": sport,
                            "dport": dport,
                            "proto": proto,
                            "payload_len": int(payload_len),
                            "tcp_flags": tcp_flags,
                            "tcp_seq": tcp_seq,
                            "tcp_ack": tcp_ack,
                            "ip_id": ip_id,
                            "is_syn": is_syn,
                        }
                    )
                except Exception:
                    parse_errors += 1
                    continue

        provenance.append(
            {
                "path": os.path.abspath(p_path),
                "filename": os.path.basename(p_path),
                "source_iface": iface_tag,
                "sha256": _sha256_file(p_path),
                "bytes": os.path.getsize(p_path),
                "raw_packets": raw_pkts,
                "tcp_udp_packets": tcp_udp_pkts,
                "payload_packets": payload_pkts,
                "fragments_skipped": frags_skipped,
                "parse_errors": parse_errors,
            }
        )
        per_iface_counts[iface_tag] = {
            "raw_packets": raw_pkts,
            "tcp_udp_packets": tcp_udp_pkts,
            "payload_packets": payload_pkts,
        }

    # Stable merge sorted by exact nanosecond timestamp; ties preserve (source_order, pkt_idx)
    merged_packets.sort(key=lambda p: (p["ts_ns"], p["source_order"], p["pkt_idx"]))

    # Explicit cross-interface duplicate-segment handling (only when merging >= 2 distinct pcaps)
    cross_iface_dups_removed = 0
    cross_iface_dup_examples: List[Dict[str, Any]] = []
    if len(specs) > 1:
        # Group exact segment identities seen on distinct interfaces so we retain the first-seen XDP ingress interface
        seg_seen: Dict[Tuple[Any, ...], Tuple[int, str]] = {}
        keep_mask = [True] * len(merged_packets)
        for idx_m, pkt in enumerate(merged_packets):
            if pkt["proto"] == "TCP":
                seg_id: Optional[Tuple[Any, ...]] = (
                    "TCP",
                    pkt["src_ip"],
                    pkt["sport"],
                    pkt["dst_ip"],
                    pkt["dport"],
                    pkt["tcp_seq"],
                    pkt["tcp_ack"],
                    pkt["tcp_flags"],
                    pkt["payload_len"],
                )
            elif pkt["ip_id"] > 0:
                seg_id = (
                    "UDP",
                    pkt["src_ip"],
                    pkt["sport"],
                    pkt["dst_ip"],
                    pkt["dport"],
                    pkt["ip_id"],
                    pkt["payload_len"],
                )
            else:
                seg_id = None

            if seg_id is None:
                continue

            if seg_id not in seg_seen:
                seg_seen[seg_id] = (idx_m, pkt["source_iface"])
                continue

            prev_idx, prev_iface = seg_seen[seg_id]
            cur_iface = pkt["source_iface"]
            if cur_iface == prev_iface:
                # Same-interface TCP retransmission: ALWAYS KEEP (matching XDP)
                continue

            # Exact same segment seen on TWO DIFFERENT interfaces: retain expected XDP first-seen ingress
            expected_first = "lan" if pkt["src_ip"].startswith(lan_prefix) else "wan"
            if cur_iface == expected_first and prev_iface != expected_first:
                # Current packet is on the true first-seen XDP ingress; drop earlier mis-ordered reflection
                keep_mask[prev_idx] = False
                seg_seen[seg_id] = (idx_m, cur_iface)
                dropped_iface = prev_iface
                kept_iface = cur_iface
            else:
                keep_mask[idx_m] = False
                dropped_iface = cur_iface
                kept_iface = prev_iface

            cross_iface_dups_removed += 1
            if len(cross_iface_dup_examples) < 10:
                cross_iface_dup_examples.append(
                    {
                        "proto": pkt["proto"],
                        "src": f"{pkt['src_ip']}:{pkt['sport']}",
                        "dst": f"{pkt['dst_ip']}:{pkt['dport']}",
                        "payload_len": pkt["payload_len"],
                        "tcp_seq": pkt["tcp_seq"],
                        "kept_iface": kept_iface,
                        "dropped_iface": dropped_iface,
                    }
                )
        merged_packets = [p for p, k in zip(merged_packets, keep_mask) if k]

    # Build canonical flows identically to ebpf/ips_engine.c and pcap_to_flows.py
    active: Dict[Tuple[str, int, str, int, str], Dict[str, Any]] = {}
    completed: List[Dict[str, Any]] = []

    for pkt in merged_packets:
        src_ip = pkt["src_ip"]
        dst_ip = pkt["dst_ip"]
        sport = pkt["sport"]
        dport = pkt["dport"]
        proto = pkt["proto"]
        ts_s = pkt["ts_s"]
        ts_ns = pkt["ts_ns"]
        payload_len = pkt["payload_len"]
        tcp_flags = pkt["tcp_flags"]
        is_syn = pkt["is_syn"]

        ckey = canonical_flow_key(src_ip, sport, dst_ip, dport, proto)
        if ckey in active:
            cur = active[ckey]
            reinit = False
            if is_syn and ((cur["flags_seen"] & 0x05) != 0 or len(cur["sizes"]) > 0):
                reinit = True
            elif idle_limit_s > 0.0 and (ts_s - cur["last_seen_ts"]) > idle_limit_s:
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
                "first_seen_ts_ns": ts_ns,
                "last_seen_ts": ts_s,
                "flags_seen": 0,
                "sizes": [],
                "dirs": [],
                "timestamps_ns": [],
                "ingress_ifaces": [],
            }

        flow = active[ckey]
        flow["last_seen_ts"] = ts_s
        flow["flags_seen"] |= tcp_flags
        if payload_len > 0 and len(flow["sizes"]) < early_n:
            direction = 0 if src_ip.startswith(lan_prefix) else 1
            flow["sizes"].append(int(payload_len))
            flow["dirs"].append(int(direction))
            flow["timestamps_ns"].append(int(ts_ns))
            flow["ingress_ifaces"].append(str(pkt["source_iface"]))

    for _ckey, flow in active.items():
        if len(flow["sizes"]) > 0:
            completed.append(flow)

    for flow in completed:
        ts_list = flow["timestamps_ns"]
        flow["iat_ns"] = [max(0, ts_list[i] - ts_list[i - 1]) for i in range(1, len(ts_list))]
        flow["valid_len"] = len(flow["sizes"])

    capture_info = {
        "pcap_count": len(specs),
        "pcap_provenance": provenance,
        "per_interface_packet_counts": per_iface_counts,
        "merged_tcp_udp_packets": len(merged_packets),
        "cross_iface_duplicate_rule": CROSS_IFACE_DUP_RULE,
        "cross_iface_duplicates_removed": cross_iface_dups_removed,
        "cross_iface_duplicate_examples": cross_iface_dup_examples,
    }
    return completed, capture_info


def extract_raw_pcap_flows(
    pcap_path: str | Sequence[str],
    early_n: int = 12,
    lan_prefix: str = "10.0.1.",
    flow_idle_s: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Backwards-compatible wrapper accepting a single path or sequence of pcap paths."""
    paths = [pcap_path] if isinstance(pcap_path, str) else list(pcap_path)
    flows, _ = extract_raw_pcap_flows_from_pcaps(paths, early_n=early_n, lan_prefix=lan_prefix, flow_idle_s=flow_idle_s)
    return flows


def _scaled_log_iat(iat_us: float) -> float:
    """Canonical log10(1 + iat_us) / 7.0 clipped to [0, 1.5] (matches ips/features.py:132-134)."""
    return min(1.5, math.log10(1.0 + max(0.0, float(iat_us))) / 7.0)


def _reconstruct_kernel_ts_ns(ke: Dict[str, Any], k_vlen: int, k_iats: List[int]) -> List[int]:
    """Reconstruct exact per-payload-packet monotonic kernel timestamps (ns) from last_ts_ns & iat_ns."""
    if k_vlen <= 0:
        return []
    last_ts = int(ke.get("last_ts_ns", 0) or 0)
    first_ts = int(ke.get("first_ts_ns", 0) or 0)
    if last_ts > 0 and len(k_iats) == k_vlen - 1:
        ts_arr = [0] * k_vlen
        ts_arr[-1] = last_ts
        for i in range(k_vlen - 2, -1, -1):
            ts_arr[i] = max(0, ts_arr[i + 1] - int(k_iats[i]))
        return ts_arr
    # Fallback when synthetic fixture omits last_ts_ns
    cur = first_ts
    out = [cur]
    for dt in k_iats:
        cur += int(dt)
        out.append(cur)
    return out


def _is_subsequence(sub: List[Tuple[int, int]], seq: List[Tuple[int, int]]) -> bool:
    it = iter(seq)
    return all(item in it for item in sub)


def _classify_mismatch(
    k_sizes: List[int],
    k_dirs: List[int],
    p_sizes: List[int],
    p_dirs: List[int],
    full_p_sizes: List[int],
    full_p_dirs: List[int],
) -> Tuple[str, str]:
    """Classify a size/dir mismatch deterministically as REORDERING, MISSING, EXTRA, or OTHER."""
    k_pairs = list(zip(k_sizes, k_dirs))
    p_pairs = list(zip(p_sizes, p_dirs))
    full_p_pairs = list(zip(full_p_sizes, full_p_dirs))

    if len(k_pairs) == len(p_pairs) and Counter(k_pairs) == Counter(p_pairs):
        reordered_pos = [i for i in range(len(k_pairs)) if k_pairs[i] != p_pairs[i]]
        return "REORDERING", f"same multiset ({len(k_pairs)} pkts), order differs at slots {reordered_pos}"

    if len(p_pairs) < len(k_pairs):
        missing = Counter(k_pairs) - Counter(p_pairs)
        return "MISSING", f"offline has {len(p_pairs)} < kernel {len(k_pairs)} pkts; missing={dict(missing)}"

    if len(p_pairs) > len(k_pairs):
        extra = Counter(p_pairs) - Counter(k_pairs)
        return "EXTRA", f"offline has {len(p_pairs)} > kernel {len(k_pairs)} pkts; extra={dict(extra)}"

    # Equal truncated length k_vlen, different multisets: distinguish EXTRA vs MISSING using full pcap sequence
    if len(full_p_pairs) > len(k_pairs) and _is_subsequence(k_pairs, full_p_pairs):
        extra = Counter(p_pairs) - Counter(k_pairs)
        return "EXTRA", f"all {len(k_pairs)} kernel pkts appear in full offline flow; extra in window={dict(extra)}"

    c_k = Counter(k_pairs)
    c_p = Counter(p_pairs)
    only_in_k = c_k - c_p
    only_in_p = c_p - c_k
    # If offline skipped one or more kernel packets so later packets shifted into the k_vlen window
    if only_in_k and not _is_subsequence(k_pairs, full_p_pairs):
        # Check if removing only_in_k from k_pairs matches prefix/subsequence of p_pairs
        k_filtered = [x for x in k_pairs if x not in only_in_k]
        if k_filtered and _is_subsequence(k_filtered, p_pairs):
            return "MISSING", f"kernel pkt(s) missing from offline={dict(only_in_k)}; shifted_in={dict(only_in_p)}"

    if only_in_p and not only_in_k:
        return "EXTRA", f"offline extra pkts={dict(only_in_p)}"
    if only_in_k and not only_in_p:
        return "MISSING", f"offline missing pkts={dict(only_in_k)}"
    return "OTHER", f"only_in_kernel={dict(only_in_k)} only_in_offline={dict(only_in_p)}"


def _feature_category(fname: str) -> str:
    if fname.startswith("size_"):
        return "size"
    if fname.startswith("dir_"):
        return "direction"
    if fname.startswith("log_iat_"):
        return "log_iat"
    if fname in ("mean_log_iat", "std_log_iat"):
        return "log_iat_agg"
    if fname == "first_payload_size":
        return "first_packet_slot"
    if fname == "valid_len":
        return "mask_validity"
    return "aggregate_non_iat"


def compare_flows(
    pcap_flows: List[Dict[str, Any]],
    kernel_events: List[Dict[str, Any]],
    early_n: int = 16,
    min_flows: int = 0,
    lan_ifindex: int = 0,
    wan_ifindex: int = 0,
    capture_info: Optional[Dict[str, Any]] = None,
    capture_mode: str = "legacy",
) -> Dict[str, Any]:
    """
    Match offline pcap flows and kernel EARLY_FLOW events by canonical 5-tuple
    across all progressive checkpoints (e.g. k in [4, 8, 16]) and compute
    size/direction exact-match rates, IAT error quantiles, mismatch forensics,
    one-sided flows, feature-component attributions, and ordering diagnostics.

    Never drops, filters, or relabels mismatched flows.
    """
    pcap_by_key: Dict[Tuple[str, int, str, int, str], List[Dict[str, Any]]] = defaultdict(list)
    for pf in pcap_flows:
        ckey = canonical_flow_key(pf["ip_a"], pf["port_a"], pf["ip_b"], pf["port_b"], pf["proto"])
        pcap_by_key[ckey].append(pf)

    kern_by_key: Dict[Tuple[str, int, str, int, str], List[Dict[str, Any]]] = defaultdict(list)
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

    # Task 2c & Task 3 forensics accumulators
    iface_checked_packets = 0
    iface_disagreements = 0
    size_dir_mismatches: List[Dict[str, Any]] = []
    all_feature_diffs: List[Dict[str, Any]] = []
    non_iat_feature_diffs: List[Dict[str, Any]] = []
    max_non_iat_diff_on_exact_match = 0.0
    mask_disagreement_count = 0
    large_outliers_gt_1ms: List[Dict[str, Any]] = []
    per_flow_reordering: List[Dict[str, Any]] = []
    matched_pcap_instances: Dict[Tuple[str, int, str, int, str], set[int]] = defaultdict(set)
    one_sided_flows: List[Dict[str, Any]] = []

    for ckey, k_list in sorted(kern_by_key.items()):
        p_list = pcap_by_key.get(ckey, [])
        flow_key_str = f"{ckey[0]}:{ckey[1]}<->{ckey[2]}:{ckey[3]}/{ckey[4]}"
        if not p_list:
            one_sided_flows.append(
                {
                    "side": "kernel_only",
                    "flow_key": flow_key_str,
                    "instance_idx": 0,
                    "kernel_events_count": len(k_list),
                    "valid_lens": [int(e.get("valid_len", len(e.get("sizes", [])))) for e in k_list],
                    "first_ts_ns": int(k_list[0].get("first_ts_ns", 0) or 0),
                    "last_ts_ns": int(k_list[-1].get("last_ts_ns", 0) or 0),
                    "sizes_preview": [int(x) for x in k_list[-1].get("sizes", [])[:8]],
                    "note": "present in kernel EARLY_FLOW events only; absent from offline pcap(s)",
                }
            )
            continue

        inst_idx = 0
        prev_vlen = 0
        flow_reorder_counted: set[int] = set()
        for ke in k_list:
            k_vlen = int(ke.get("valid_len", len(ke.get("sizes", []))))
            k_vlen = min(k_vlen, early_n)
            if prev_vlen > 0 and k_vlen <= prev_vlen:
                if (inst_idx + 1) < len(p_list):
                    inst_idx += 1
                else:
                    one_sided_flows.append(
                        {
                            "side": "kernel_only",
                            "flow_key": flow_key_str,
                            "instance_idx": inst_idx + 1,
                            "kernel_events_count": 1,
                            "valid_lens": [k_vlen],
                            "first_ts_ns": int(ke.get("first_ts_ns", 0) or 0),
                            "last_ts_ns": int(ke.get("last_ts_ns", 0) or 0),
                            "sizes_preview": [int(x) for x in ke.get("sizes", [])[:8]],
                            "note": "excess kernel flow instance on reused 5-tuple",
                        }
                    )
                    continue
            prev_vlen = k_vlen

            pf = p_list[inst_idx]
            matched_pcap_instances[ckey].add(inst_idx)
            matched_pairs += 1
            c_stat = per_ckpt_stats[k_vlen]
            c_stat["matched"] += 1

            k_sizes = [int(x) for x in ke["sizes"][:k_vlen]]
            p_sizes = [int(x) for x in pf["sizes"][:k_vlen]]
            sizes_ok = k_sizes == p_sizes
            if sizes_ok:
                size_exact_matches += 1
                c_stat["size_ok"] += 1

            k_dirs = [int(x) for x in ke["dirs"][:k_vlen]]
            p_dirs = [int(x) for x in pf["dirs"][:k_vlen]]
            dirs_ok = k_dirs == p_dirs
            if dirs_ok:
                dir_exact_matches += 1
                c_stat["dir_ok"] += 1

            if k_sizes and p_sizes and (k_sizes[0] != p_sizes[0] or k_dirs[0] != p_dirs[0]):
                first_packet_disagreements += 1

            flow_label = f"{flow_key_str}#{inst_idx}@k={k_vlen}"
            k_iats = [int(x) for x in ke.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            p_iats = [int(x) for x in pf.get("iat_ns", [])[: max(0, k_vlen - 1)]]
            p_ts_ns = [int(x) for x in pf.get("timestamps_ns", [])[:k_vlen]]
            p_ifaces = [str(x) for x in pf.get("ingress_ifaces", [])[:k_vlen]]
            k_ts_ns = _reconstruct_kernel_ts_ns(ke, k_vlen, k_iats)

            # Task 2c: verify source_iface against kernel lan_ifindex / ingress_ifindexes / dirs
            ev_lan_if = int(ke.get("lan_ifindex", lan_ifindex) or lan_ifindex)
            ev_wan_if = int(ke.get("wan_ifindex", wan_ifindex) or wan_ifindex)
            ev_ifaces = ke.get("ingress_ifindexes")
            for idx_p in range(min(len(k_dirs), len(p_ifaces))):
                src_if = p_ifaces[idx_p]
                if src_if not in ("lan", "wan"):
                    continue
                iface_checked_packets += 1
                if isinstance(ev_ifaces, list) and idx_p < len(ev_ifaces) and (ev_lan_if > 0 or ev_wan_if > 0):
                    raw_if = int(ev_ifaces[idx_p])
                    expected_if = "lan" if raw_if == ev_lan_if else ("wan" if raw_if == ev_wan_if else "unknown")
                else:
                    expected_if = "lan" if k_dirs[idx_p] == 0 else "wan"
                if expected_if in ("lan", "wan") and src_if != expected_if:
                    iface_disagreements += 1

            # Task 3(a): record EVERY size/dir mismatch without dropping or relabeling
            has_mismatch = not (sizes_ok and dirs_ok)
            if has_mismatch:
                cls_tag, detail = _classify_mismatch(
                    k_sizes,
                    k_dirs,
                    p_sizes,
                    p_dirs,
                    [int(x) for x in pf.get("sizes", [])],
                    [int(x) for x in pf.get("dirs", [])],
                )
                size_dir_mismatches.append(
                    {
                        "flow_key": flow_key_str,
                        "instance_idx": inst_idx,
                        "checkpoint_valid_len": k_vlen,
                        "classification": cls_tag,
                        "kernel_sizes": k_sizes,
                        "offline_sizes": p_sizes,
                        "kernel_dirs": k_dirs,
                        "offline_dirs": p_dirs,
                        "kernel_ts_ns": k_ts_ns,
                        "pcap_ts_ns": p_ts_ns,
                        "pcap_ifaces": p_ifaces,
                        "detail": detail,
                    }
                )
                if cls_tag == "REORDERING" and inst_idx not in flow_reorder_counted:
                    flow_reorder_counted.add(inst_idx)
                    disordered = sum(1 for a_s, a_d, b_s, b_d in zip(k_sizes, k_dirs, p_sizes, p_dirs) if (a_s, a_d) != (b_s, b_d))
                    per_flow_reordering.append(
                        {
                            "flow_key": flow_key_str,
                            "instance_idx": inst_idx,
                            "checkpoint_valid_len": k_vlen,
                            "out_of_order_packets": disordered,
                        }
                    )

            # Per-position IAT diffs + Task 3(c) >1 ms outlier interface/direction log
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
                if_prev = p_ifaces[i] if i < len(p_ifaces) else "unknown"
                if_curr = p_ifaces[i + 1] if (i + 1) < len(p_ifaces) else "unknown"
                pkt_dir_label = "lan->wan" if d_curr == 0 else ("wan->lan" if d_curr == 1 else "unknown")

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
                        "pcap_iface_prev": if_prev,
                        "pcap_iface_curr": if_curr,
                        "pkt_direction": pkt_dir_label,
                        "kernel_iat_us": round(k_us, 3),
                        "pcap_iat_us": round(p_us, 3),
                        "abs_diff_us": round(diff_us, 3),
                        "signed_diff_us": round(signed_us, 3),
                        "log_iat_feat_diff": round(feat_diff, 6),
                        "ref_min_iat_us": round(min(k_us, p_us), 3),
                    }
                )
                if diff_us > 1000.0:
                    large_outliers_gt_1ms.append(
                        {
                            "flow": flow_label,
                            "checkpoint_valid_len": k_vlen,
                            "position": i + 1,
                            "dir_transition": d_trans,
                            "pkt_direction": pkt_dir_label,
                            "pcap_iface_prev": if_prev,
                            "pcap_iface_curr": if_curr,
                            "kernel_iat_us": round(k_us, 3),
                            "pcap_iat_us": round(p_us, 3),
                            "signed_diff_us": round(signed_us, 3),
                        }
                    )

            # Task 3(b): full per-feature component breakdown (all slots + non-IAT slots + mask check)
            k_vec = build_early_vector(k_sizes, k_dirs, [x / 1e6 for x in k_iats], early_n=k_vlen)
            p_vec = build_early_vector(p_sizes, p_dirs, [x / 1e6 for x in p_iats], early_n=k_vlen)
            diff_vec = np.abs(k_vec - p_vec)
            vec_max_diffs.append(float(np.max(diff_vec)))

            k_mask = build_valid_mask_matrix(k_vec.reshape(1, -1), expected_early_n=k_vlen)[0]
            p_mask = build_valid_mask_matrix(p_vec.reshape(1, -1), expected_early_n=k_vlen)[0]
            if not np.array_equal(k_mask, p_mask):
                mask_disagreement_count += 1

            feat_names = get_feature_names(k_vlen)
            for j, fname in enumerate(feat_names):
                ad = float(diff_vec[j])
                cat = _feature_category(fname)
                entry = {
                    "flow": flow_label,
                    "checkpoint_valid_len": k_vlen,
                    "feature_index": j,
                    "feature_name": fname,
                    "category": cat,
                    "kernel_value": round(float(k_vec[j]), 6),
                    "offline_value": round(float(p_vec[j]), 6),
                    "abs_diff": round(ad, 6),
                    "has_size_dir_mismatch": has_mismatch,
                }
                if ad > 0.0:
                    all_feature_diffs.append(entry)
                    if cat not in ("log_iat", "log_iat_agg"):
                        non_iat_feature_diffs.append(entry)
                        if not has_mismatch and ad > max_non_iat_diff_on_exact_match:
                            max_non_iat_diff_on_exact_match = ad

    # Identify pcap-only flows (never matched to any kernel EARLY_FLOW event)
    for ckey, p_list in sorted(pcap_by_key.items()):
        flow_key_str = f"{ckey[0]}:{ckey[1]}<->{ckey[2]}:{ckey[3]}/{ckey[4]}"
        seen_insts = matched_pcap_instances.get(ckey, set())
        for idx_p, pf in enumerate(p_list):
            if idx_p in seen_insts:
                continue
            vlen_p = int(pf.get("valid_len", len(pf.get("sizes", []))))
            ts_list = pf.get("timestamps_ns", [])
            one_sided_flows.append(
                {
                    "side": "pcap_only",
                    "flow_key": flow_key_str,
                    "instance_idx": idx_p,
                    "kernel_events_count": 0,
                    "valid_lens": [vlen_p],
                    "first_ts_ns": int(ts_list[0]) if ts_list else int(pf.get("first_seen_ts_ns", 0)),
                    "last_ts_ns": int(ts_list[-1]) if ts_list else int(pf.get("first_seen_ts_ns", 0)),
                    "sizes_preview": [int(x) for x in pf.get("sizes", [])[:8]],
                    "note": "valid_len < 4 (below ckpt 0; kernel does not emit)"
                    if vlen_p < 4
                    else "valid_len >= 4 (present in pcap only; no kernel EARLY_FLOW event)",
                }
            )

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

    max_vec_diff = float(np.max(vec_max_diffs)) if vec_max_diffs else 0.0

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

    # Diagnostics (Prompt 11 Item 4b + Prompt 15 Task 2 & Task 3)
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
    worst_10_feature_diffs = sorted(all_feature_diffs, key=lambda r: (-r["abs_diff"], r["feature_index"]))[:10]
    worst_10_non_iat_feature_diffs = sorted(non_iat_feature_diffs, key=lambda r: (-r["abs_diff"], r["feature_index"]))[:10]
    large_outliers_sorted = sorted(large_outliers_gt_1ms, key=lambda r: -abs(r["signed_diff_us"]))

    outliers_by_iface_dir: Dict[str, int] = {}
    for o in large_outliers_sorted:
        k_od = f"{o['pcap_iface_curr']}:{o['pkt_direction']}"
        outliers_by_iface_dir[k_od] = outliers_by_iface_dir.get(k_od, 0) + 1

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
            ad_arr = np.array([r["abs_diff_us"] for r in sub], dtype=np.float64)
            fd_arr = np.array([r["log_iat_feat_diff"] for r in sub], dtype=np.float64)
            magnitude_bins[b_name] = {
                "count": len(sub),
                "abs_diff_p50_us": round(float(np.percentile(ad_arr, 50)), 3),
                "abs_diff_p95_us": round(float(np.percentile(ad_arr, 95)), 3),
                "log_feat_diff_p95": round(float(np.percentile(fd_arr, 95)), 6),
                "log_feat_diff_max": round(float(np.max(fd_arr)), 6),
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
    if size_dir_mismatches:
        diag_flags.append(f"size_dir_mismatches={len(size_dir_mismatches)}")
    if iface_disagreements > 0:
        diag_flags.append(f"interface_disagreements={iface_disagreements}")
    if min_flows > 0 and len(pcap_flows) < min_flows:
        diag_flags.append(f"offline_flows_below_target({len(pcap_flows)}<{min_flows})")

    ge_100_diffs = [r["log_iat_feat_diff"] for r in pair_records if r["ref_min_iat_us"] >= 100.0]
    secondary_ge_100 = float(max(ge_100_diffs)) if ge_100_diffs else 0.0

    mismatch_class_counts = dict(Counter(m["classification"] for m in size_dir_mismatches))
    max_explained_by_mismatch = bool(worst_10_feature_diffs and worst_10_feature_diffs[0].get("has_size_dir_mismatch", False))

    diagnostics: Dict[str, Any] = {
        "capture_mode": capture_mode,
        "first_packet_disagreement_count": first_packet_disagreements,
        "flags": diag_flags,
        "per_position": per_position,
        "worst_10_pairs": worst_10_pairs,
        "worst_10_feature_diffs": worst_10_feature_diffs,
        "worst_10_non_iat_feature_diffs": worst_10_non_iat_feature_diffs,
        "max_feature_diff_explained_by_size_dir_mismatch": max_explained_by_mismatch,
        "max_non_iat_diff_on_exact_match_flows": round(max_non_iat_diff_on_exact_match, 6),
        "mask_disagreement_count": mask_disagreement_count,
        "size_dir_mismatch_count": len(size_dir_mismatches),
        "size_dir_mismatch_classifications": mismatch_class_counts,
        "size_dir_mismatches": size_dir_mismatches,
        "one_sided_flow_count": len(one_sided_flows),
        "kernel_only_flow_count": sum(1 for o in one_sided_flows if o["side"] == "kernel_only"),
        "pcap_only_flow_count": sum(1 for o in one_sided_flows if o["side"] == "pcap_only"),
        "one_sided_flows": one_sided_flows,
        "interface_checks": {
            "checked_packets": iface_checked_packets,
            "interface_disagreements": iface_disagreements,
        },
        "ordering_diagnostics": {
            "flows_with_reordering": len(per_flow_reordering),
            "out_of_order_packets_total": sum(r["out_of_order_packets"] for r in per_flow_reordering),
            "per_flow_reordering": per_flow_reordering,
            "outliers_gt_1ms_count": len(large_outliers_sorted),
            "outliers_gt_1ms_by_iface_dir": outliers_by_iface_dir,
            "large_outliers_gt_1ms_top20": large_outliers_sorted[:20],
        },
        "magnitude_bins": magnitude_bins,
        "signed_diff_summary": signed_summary,
    }
    if capture_info is not None:
        diagnostics["capture_info"] = capture_info

    # Pre-registered pass/fail targets (UNCHANGED; never loosened)
    passed = bool(
        matched_pairs > 0
        and len(pcap_flows) >= int(min_flows)
        and size_match_rate == 1.0
        and dir_match_rate == 1.0
        and first_packet_disagreements == 0
        and iat_p50 < 200.0
        and iat_p95 < 500.0
        and iat_p99 < 1000.0
        and max_vec_diff < 0.05
    )

    # Readability split (P16 Task 3). Same conditions as `passed`, only grouped; `passed` is NOT derived from these.
    content_passed = bool(
        matched_pairs > 0
        and len(pcap_flows) >= int(min_flows)
        and size_match_rate == 1.0
        and dir_match_rate == 1.0
        and first_packet_disagreements == 0
    )
    timing_passed = bool(iat_p50 < 200.0 and iat_p95 < 500.0 and iat_p99 < 1000.0 and max_vec_diff < 0.05)

    return {
        "content_passed": content_passed,
        "timing_passed": timing_passed,
        "capture_mode": capture_mode,
        "min_flows_target": int(min_flows),
        "pcap_flow_count": len(pcap_flows),
        "kernel_unique_flow_count": len(kern_by_key),
        "kernel_event_count": len(kernel_events),
        "matched_flows": matched_pairs,
        "size_exact_match_rate": size_match_rate,
        "dir_exact_match_rate": dir_match_rate,
        "first_packet_disagreement_count": first_packet_disagreements,
        "iat_diff_p50_us": iat_p50,
        "iat_diff_p95_us": iat_p95,
        "iat_diff_p99_us": iat_p99,
        "iat_diff_max_us": iat_max,
        "feature_vec_max_abs_diff": max_vec_diff,
        "secondary_log_iat_max_diff_ge_100us": round(secondary_ge_100, 6),
        "size_dir_mismatch_count": len(size_dir_mismatches),
        "interface_disagreements": iface_disagreements,
        "per_checkpoint": per_checkpoint_summary,
        "capture_info": capture_info or {},
        "diagnostics": diagnostics,
        "passed": passed,
    }


def write_mismatch_csvs(metrics: Dict[str, Any], out_dir: str) -> Tuple[str, str]:
    """Write mismatches.csv and one_sided_flows.csv alongside the equivalence report (Prompt 15 Task 3a)."""
    os.makedirs(out_dir, exist_ok=True)
    diag = metrics.get("diagnostics", {})

    mismatches_csv = os.path.join(out_dir, "mismatches.csv")
    m_cols = [
        "flow_key",
        "instance_idx",
        "checkpoint_valid_len",
        "classification",
        "kernel_sizes",
        "offline_sizes",
        "kernel_dirs",
        "offline_dirs",
        "kernel_ts_ns",
        "pcap_ts_ns",
        "pcap_ifaces",
        "detail",
    ]
    with open(mismatches_csv, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=m_cols)
        w.writeheader()
        for row in diag.get("size_dir_mismatches", []):
            w.writerow(
                {
                    "flow_key": row["flow_key"],
                    "instance_idx": row["instance_idx"],
                    "checkpoint_valid_len": row["checkpoint_valid_len"],
                    "classification": row["classification"],
                    "kernel_sizes": json.dumps(row["kernel_sizes"]),
                    "offline_sizes": json.dumps(row["offline_sizes"]),
                    "kernel_dirs": json.dumps(row["kernel_dirs"]),
                    "offline_dirs": json.dumps(row["offline_dirs"]),
                    "kernel_ts_ns": json.dumps(row["kernel_ts_ns"]),
                    "pcap_ts_ns": json.dumps(row["pcap_ts_ns"]),
                    "pcap_ifaces": json.dumps(row["pcap_ifaces"]),
                    "detail": row["detail"],
                }
            )

    onesided_csv = os.path.join(out_dir, "one_sided_flows.csv")
    o_cols = [
        "side",
        "flow_key",
        "instance_idx",
        "kernel_events_count",
        "valid_lens",
        "first_ts_ns",
        "last_ts_ns",
        "sizes_preview",
        "note",
    ]
    with open(onesided_csv, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=o_cols)
        w.writeheader()
        for row in diag.get("one_sided_flows", []):
            w.writerow(
                {
                    "side": row["side"],
                    "flow_key": row["flow_key"],
                    "instance_idx": row["instance_idx"],
                    "kernel_events_count": row["kernel_events_count"],
                    "valid_lens": json.dumps(row["valid_lens"]),
                    "first_ts_ns": row["first_ts_ns"],
                    "last_ts_ns": row["last_ts_ns"],
                    "sizes_preview": json.dumps(row["sizes_preview"]),
                    "note": row["note"],
                }
            )

    return mismatches_csv, onesided_csv


def write_diagnostics_artifacts(
    metrics: Dict[str, Any],
    out_dir: str,
    smoke_watermark: bool = False,
) -> Tuple[str, str]:
    """Write diagnostics.json, diagnostics.png, mismatches.csv, and one_sided_flows.csv."""
    os.makedirs(out_dir, exist_ok=True)
    write_mismatch_csvs(metrics, out_dir)
    diag = metrics.get("diagnostics", {})
    diag_payload = {
        "passed_preregistered": bool(metrics.get("passed", False)),
        "capture_mode": metrics.get("capture_mode", "legacy"),
        "pcap_flow_count": metrics.get("pcap_flow_count", 0),
        "kernel_unique_flow_count": metrics.get("kernel_unique_flow_count", 0),
        "matched_flows": metrics.get("matched_flows", 0),
        "size_exact_match_rate": metrics.get("size_exact_match_rate", 0.0),
        "dir_exact_match_rate": metrics.get("dir_exact_match_rate", 0.0),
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
) -> None:
    """Write human-readable equivalence report to Markdown, JSON, diagnostics.json/.png, and mismatch CSVs."""
    abs_md = os.path.abspath(out_md_path)
    out_dir = os.path.dirname(abs_md)
    os.makedirs(out_dir, exist_ok=True)
    status_str = "PASS" if metrics["passed"] else "FAIL"
    sec_val = float(metrics.get("secondary_log_iat_max_diff_ge_100us", 0.0))
    diag = metrics.get("diagnostics", {})
    flags_str = ", ".join(diag.get("flags", [])) if diag.get("flags") else "none"
    sd = diag.get("signed_diff_summary", {})
    cap_info = metrics.get("capture_info") or {}
    min_flows_tgt = int(metrics.get("min_flows_target", 0))
    flow_target_str = f">= {min_flows_tgt}" if min_flows_tgt > 0 else ">= 40 (live S6)"

    lines = [
        "# Kernel-vs-Offline Feature Equivalence Report (N6)",
        "",
        f"- **Overall Pre-Registered Status**: **{status_str}** (PASS only if BOTH S6-content and S6-timing pass)",
        f"- **S6-content** (flows, sizes/dirs, first-packet): **{'PASS' if metrics.get('content_passed') else 'FAIL'}**",
        f"- **S6-timing** (IAT p50/p95/p99, feature diff): **{'PASS' if metrics.get('timing_passed') else 'FAIL'}**",
        f"- **One-sided flows (informational)**: {diag.get('one_sided_flow_count', 0)}",
        f"- **Capture Mode**: `{metrics.get('capture_mode', 'legacy')}`",
        f"- **Offline Pcap Flows**: {metrics['pcap_flow_count']} (target: {flow_target_str})",
        f"- **Kernel Unique Flows**: {metrics.get('kernel_unique_flow_count', 0)}",
        f"- **Kernel `EARLY_FLOW` Events**: {metrics['kernel_event_count']}",
        f"- **Matched Canonical Events**: {metrics['matched_flows']}",
        "",
        "## Equivalence Metrics (Pre-Registered Targets — Unchanged)",
        "",
        "| Metric | Value | Target |",
        "|--------|-------|--------|",
        f"| Offline Pcap Flows | {metrics['pcap_flow_count']} | {flow_target_str} |",
        f"| `sizes[0..N-1]` Exact Match Rate | {metrics['size_exact_match_rate'] * 100:.2f}% | 100.00% |",
        f"| `dirs[0..N-1]` Exact Match Rate | {metrics['dir_exact_match_rate'] * 100:.2f}% | 100.00% |",
        f"| First-Packet Disagreements | {diag.get('first_packet_disagreement_count', 0)} | 0 |",
        f"| `|IAT_kernel - IAT_pcap|` p50 | {metrics['iat_diff_p50_us']:.2f} us | < 200 us |",
        f"| `|IAT_kernel - IAT_pcap|` p95 | {metrics['iat_diff_p95_us']:.2f} us | < 500 us |",
        f"| `|IAT_kernel - IAT_pcap|` p99 | {metrics['iat_diff_p99_us']:.2f} us | < 1000 us |",
        f"| Max Normalized Feature Vector Diff | {metrics['feature_vec_max_abs_diff']:.6f} | < 0.05 |",
        f"| Secondary `log_iat` Max Diff (excluding gaps < 100 us) | {sec_val:.6f} | secondary / exploratory |",
        "",
        "> **Disclosure**: secondary metric added after seeing the VM result; the pre-registered pass/fail criterion is unchanged"
        + (" and currently FAILS." if not metrics["passed"] else "."),
        "",
    ]

    if cap_info.get("pcap_provenance"):
        lines.extend(
            [
                "## Capture Provenance & Per-Interface Counts",
                "",
                "| Source Interface | File | Bytes | Raw Pkts | TCP/UDP Pkts | Payload Pkts | SHA-256 (prefix) |",
                "|------------------|------|------:|---------:|-------------:|-------------:|------------------|",
            ]
        )
        for pv in cap_info["pcap_provenance"]:
            lines.append(
                f"| `{pv['source_iface']}` | `{pv['filename']}` | {pv['bytes']} | {pv['raw_packets']} | "
                f"{pv['tcp_udp_packets']} | {pv['payload_packets']} | `{pv['sha256'][:16]}` |"
            )
        lines.extend(
            [
                "",
                f"- **Cross-Interface Duplicate Segments Removed**: {cap_info.get('cross_iface_duplicates_removed', 0)}",
                f"- **Interface Verification (`lan_ifindex`/`dirs`)**: checked={diag.get('interface_checks', {}).get('checked_packets', 0)}, "
                f"disagreements={diag.get('interface_checks', {}).get('interface_disagreements', 0)}",
                "",
            ]
        )

    lines.extend(
        [
            "## Timing, Ordering & Feature-Skew Diagnostics",
            "",
            f"- **First-Packet Disagreement Count**: {diag.get('first_packet_disagreement_count', 0)}",
            f"- **Size/Dir Mismatches**: {diag.get('size_dir_mismatch_count', 0)} ({diag.get('size_dir_mismatch_classifications', {})})",
            f"- **One-Sided Flows**: total={diag.get('one_sided_flow_count', 0)} "
            f"(kernel_only={diag.get('kernel_only_flow_count', 0)}, pcap_only={diag.get('pcap_only_flow_count', 0)})",
            f"- **Max Feature Diff Explained by Size/Dir Mismatch**: `{diag.get('max_feature_diff_explained_by_size_dir_mismatch', False)}` "
            f"(max non-IAT diff on exact-match flows: `{diag.get('max_non_iat_diff_on_exact_match_flows', 0.0):.6f}`)",
            f"- **Automated Diagnostic Flags**: `{flags_str}`",
            f"- **Signed (`IAT_kernel - IAT_pcap`)**: mean={sd.get('mean_us', 0.0):.2f} us, "
            f"median={sd.get('median_us', 0.0):.2f} us, p05={sd.get('p05_us', 0.0):.2f} us, p95={sd.get('p95_us', 0.0):.2f} us, "
            f"frac_pos={sd.get('frac_positive', 0.0):.4f}, frac_neg={sd.get('frac_negative', 0.0):.4f}",
            f"- **> 1 ms Outliers by `(iface:dir)`**: `{diag.get('ordering_diagnostics', {}).get('outliers_gt_1ms_by_iface_dir', {})}` "
            f"(total={diag.get('ordering_diagnostics', {}).get('outliers_gt_1ms_count', 0)})",
            "",
            "### Feature Difference Binned by True IAT Magnitude (`min(kernel, pcap)`)",
            "",
            "| IAT Magnitude Bin | Count | `|ΔIAT|` p50 (us) | `|ΔIAT|` p95 (us) | Max `|Δ log_iat|` |",
            "|-------------------|-------|-------------------|-------------------|-------------------|",
        ]
    )
    for b_name in ("<100us", "100us-1ms", "1-10ms", ">10ms"):
        b_row = diag.get("magnitude_bins", {}).get(b_name, {})
        lines.append(
            f"| `{b_name}` | {b_row.get('count', 0)} | {b_row.get('abs_diff_p50_us', 0.0):.2f} | "
            f"{b_row.get('abs_diff_p95_us', 0.0):.2f} | {b_row.get('log_feat_diff_max', 0.0):.6f} |"
        )

    lines.extend(
        [
            "",
            "### Worst 10 Feature-Component Differences (All Slots)",
            "",
            "| Flow | Slot | Feature | Category | Kernel | Offline | `|Δ|` | Size/Dir Mismatch? |",
            "|------|-----:|---------|----------|-------:|--------:|------:|--------------------|",
        ]
    )
    for wf in diag.get("worst_10_feature_diffs", []):
        lines.append(
            f"| `{wf['flow']}` | {wf['feature_index']} | `{wf['feature_name']}` | `{wf['category']}` | "
            f"{wf['kernel_value']:.6f} | {wf['offline_value']:.6f} | {wf['abs_diff']:.6f} | `{wf['has_size_dir_mismatch']}` |"
        )

    lines.extend(
        [
            "",
            "### Worst 10 NON-IAT Feature-Component Differences",
            "",
            "| Flow | Slot | Feature | Category | Kernel | Offline | `|Δ|` | Size/Dir Mismatch? |",
            "|------|-----:|---------|----------|-------:|--------:|------:|--------------------|",
        ]
    )
    for wf in diag.get("worst_10_non_iat_feature_diffs", []):
        lines.append(
            f"| `{wf['flow']}` | {wf['feature_index']} | `{wf['feature_name']}` | `{wf['category']}` | "
            f"{wf['kernel_value']:.6f} | {wf['offline_value']:.6f} | {wf['abs_diff']:.6f} | `{wf['has_size_dir_mismatch']}` |"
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
            "### Worst 10 `(flow, position)` IAT Pairs",
            "",
            "| Flow | Pos | Dir | Iface | Kernel IAT (us) | Pcap IAT (us) | Signed Diff (us) | `|Δ log_iat|` |",
            "|------|-----|-----|-------|-----------------|---------------|------------------|---------------|",
        ]
    )
    for w in diag.get("worst_10_pairs", []):
        lines.append(
            f"| `{w['flow']}` | {w['position']} | `{w['dir_transition']}` | `{w.get('pcap_iface_curr', 'unknown')}` | "
            f"{w['kernel_iat_us']:.2f} | {w['pcap_iat_us']:.2f} | {w['signed_diff_us']:+.2f} | {w['log_iat_feat_diff']:.6f} |"
        )

    mismatches = diag.get("size_dir_mismatches", [])
    if mismatches:
        lines.extend(
            [
                "",
                "### Size / Direction Mismatches (`mismatches.csv`, Never Dropped or Relabeled)",
                "",
                "| Flow Key | Ckpt | Class | Kernel Sizes | Offline Sizes | Kernel Dirs | Offline Dirs | Detail |",
                "|----------|-----:|-------|--------------|---------------|-------------|--------------|--------|",
            ]
        )
        for m in mismatches:
            lines.append(
                f"| `{m['flow_key']}#{m['instance_idx']}` | {m['checkpoint_valid_len']} | `{m['classification']}` | "
                f"`{m['kernel_sizes']}` | `{m['offline_sizes']}` | `{m['kernel_dirs']}` | `{m['offline_dirs']}` | {m['detail']} |"
            )

    onesided = diag.get("one_sided_flows", [])
    if onesided:
        lines.extend(
            [
                "",
                "### Flows Seen by Only One Side (`one_sided_flows.csv`)",
                "",
                "| Side | Flow Key | Valid Lens | Sizes Preview | Note |",
                "|------|----------|------------|---------------|------|",
            ]
        )
        for o in onesided:
            lines.append(
                f"| `{o['side']}` | `{o['flow_key']}#{o['instance_idx']}` | `{o['valid_lens']}` | `{o['sizes_preview']}` | {o['note']} |"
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify kernel-vs-offline feature equivalence")
    parser.add_argument(
        "--pcap",
        action="append",
        required=True,
        help="Path to pcap file (may be repeated or comma-separated for multi-interface ingress merge)",
    )
    parser.add_argument("--events", required=True, help="Path to kernel EARLY_FLOW JSONL file")
    parser.add_argument("--early-n", type=int, default=None, help="Early-packet cutoff (defaults to configs/system.yaml)")
    parser.add_argument("--min-flows", type=int, default=0, help="Pre-registered minimum offline flow count (40 in live S6)")
    parser.add_argument("--lan-ifindex", type=int, default=0, help="Optional Linux ifindex of v-lan-gw")
    parser.add_argument("--wan-ifindex", type=int, default=0, help="Optional Linux ifindex of v-wan-gw")
    parser.add_argument("--capture-mode", default="auto", help="Capture mode label (ingress_both or legacy)")
    parser.add_argument("--out", default=os.path.join(REPO_DIR, "results", "equivalence", "report.md"))
    parser.add_argument("--smoke-watermark", action="store_true", help="Stamp diagnostics.png with SYNTHETIC SMOKE watermark")
    args = parser.parse_args()

    pcap_paths = normalize_pcap_args(args.pcap)
    early_n = int(args.early_n) if args.early_n is not None else resolve_default_early_n()
    cap_mode = args.capture_mode
    if cap_mode == "auto":
        cap_mode = "ingress_both" if len(pcap_paths) >= 2 else "legacy"

    pcap_flows, capture_info = extract_raw_pcap_flows_from_pcaps(pcap_paths, early_n=early_n)
    kernel_events = load_kernel_events_jsonl(args.events)
    metrics = compare_flows(
        pcap_flows,
        kernel_events,
        early_n=early_n,
        min_flows=int(args.min_flows),
        lan_ifindex=int(args.lan_ifindex),
        wan_ifindex=int(args.wan_ifindex),
        capture_info=capture_info,
        capture_mode=cap_mode,
    )
    write_equivalence_report(metrics, args.out, smoke_watermark=bool(args.smoke_watermark))
    sd = metrics["diagnostics"]["signed_diff_summary"]
    print(
        f"[+] Equivalence report written to {args.out}: {'PASS' if metrics['passed'] else 'FAIL'} "
        f"(mode={cap_mode}, pcap_flows={metrics['pcap_flow_count']}, matched={metrics['matched_flows']}, "
        f"sizes={metrics['size_exact_match_rate'] * 100:.2f}%, dirs={metrics['dir_exact_match_rate'] * 100:.2f}%, "
        f"signed_med={sd['median_us']:+.2f}us, p95={metrics['iat_diff_p95_us']:.2f}us, "
        f"p99={metrics['iat_diff_p99_us']:.2f}us, max_vec_diff={metrics['feature_vec_max_abs_diff']:.6f}, "
        f"mismatches={metrics['size_dir_mismatch_count']})"
    )
    if not metrics["passed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
