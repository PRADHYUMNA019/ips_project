#!/usr/bin/env python3
"""datasets/extract_real_flows_p10.py — Stream-extract real public pcaps to Parquet & audit joins (Prompt 10 §4.2–4.3).

Streams without loading entire archives into memory:
  1. `D:\\ips_data\\tqh_c2\\TQH-C2_pcap_D_merlin_h2.zip` (12 cell pcaps, Merlin HTTP/2-over-TLS)
     -> canonical `3N+8` early-flow vectors (`early_n=16`, `flow_idle_s=120.0`), joined against
        `TQH-C2_labels_D.zip` (`labeled.jsonl` + `manifest.json`), partitioned strictly into the
        frozen capture-disjoint splits from `docs/EXPERIMENT_PLAN.md` §2.1.
  2. `D:\\ips_data\\iot23\\CTU-Honeypot-Capture-{4-1,5-1,7-1}` (8 benign pcaps)
     -> canonical `3N+8` early-flow vectors (`iot23_benign_flows.parquet`).

Writes processed Parquet tables ONLY to `$IPS_DATA_ROOT/processed` (never committed to git) and
writes small CSV/JSON audit tables to `demo/evidence/real/`.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time
import zipfile
from collections import defaultdict
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

os.environ["OMP_NUM_THREADS"] = "4"
os.environ["MKL_NUM_THREADS"] = "4"

REPO_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_DIR)

from datasets.adapters.iot23_adapter import validate_iot23_capture_label
from ips.data.build_splits import verify_split_integrity
from ips.features import assert_no_forbidden_features, get_feature_names
from ips.offline.pcap_to_flows import canonical_flow_key, extract_flows_from_pcap

# Pre-registered capture-disjoint split map frozen in docs/EXPERIMENT_PLAN.md §2.1
FROZEN_TQH_SPLIT_MAP: Dict[str, str] = {
    "D_i30_j0": "train",
    "D_i300_j0": "train",
    "D_i1800_j0": "train",
    "D_i3600_j30": "train",
    "D_i30_j30": "calibration",
    "D_i1800_j70": "calibration",
    "D_i3600_j70": "calibration",
    "D_i300_j30": "validation",
    "D_i30_j70": "test",
    "D_i300_j70": "test",
    "D_i1800_j30": "test",
    "D_i3600_j0": "test",
}

# Client LAN CIDRs in TQH-C2 D: benign_gen=172.30.0.30 (/28) and victims=172.30.0.40..51 (/27),
# excluding C2 server 172.30.0.10 so both external WAN servers and 172.30.0.10 have responder dir=1.
TQH_CLIENT_LAN_CIDRS = ["172.30.0.16/28", "172.30.0.32/27"]


def get_data_root() -> str:
    return os.environ.get("IPS_DATA_ROOT", r"D:\ips_data")


def _load_cell_labels_and_manifest(labels_zip: zipfile.ZipFile, cell_name: str) -> Tuple[Dict[Any, List[Dict[str, Any]]], Dict[str, Any]]:
    """Index Zeek `labeled.jsonl` flows by canonical 5-tuple + parse `manifest.json` for one TQH-C2 D cell."""
    by_ckey: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    manifest: Dict[str, Any] = {}

    manifest_member = f"{cell_name}/manifest.json"
    if manifest_member in labels_zip.namelist():
        manifest = json.loads(labels_zip.read(manifest_member).decode("utf-8"))

    labeled_member = f"{cell_name}/labeled.jsonl"
    with labels_zip.open(labeled_member) as lf:
        for raw_ln in lf:
            ln = raw_ln.strip()
            if not ln:
                continue
            obj = json.loads(ln.decode("utf-8"))
            proto = str(obj.get("proto", "tcp")).upper()
            if proto not in ("TCP", "UDP"):
                continue
            try:
                ck = canonical_flow_key(
                    str(obj["orig_h"]),
                    int(obj["orig_p"]),
                    str(obj["resp_h"]),
                    int(obj["resp_p"]),
                    proto,
                )
            except Exception:
                continue
            ts = float(obj.get("ts", 0.0))
            dur = float(obj.get("duration") or 0.0)
            by_ckey[ck].append(
                {
                    "ts": ts,
                    "end_ts": ts + max(0.0, dur),
                    "label": str(obj.get("label", "unknown")),
                    "uid": str(obj.get("uid", "")),
                    "ja4": str(obj.get("ja4") or ""),
                    "interval_s": int(obj.get("interval_s", manifest.get("interval_s", 0))),
                    "jitter_pct": int(obj.get("jitter_pct", manifest.get("jitter_pct", 0))),
                }
            )
    for ck in by_ckey:
        by_ckey[ck].sort(key=lambda r: r["ts"])
    return by_ckey, manifest


def _join_cell_flows(
    df_cell: pd.DataFrame,
    by_ckey: Dict[Any, List[Dict[str, Any]]],
    manifest: Dict[str, Any],
    cell_name: str,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Join extracted pcap flows for one TQH-C2 cell against Zeek `labeled.jsonl` + `manifest.json`."""
    topo = manifest.get("topology", {})
    c2_ips = set(topo.get("c2", ["172.30.0.10"]))
    victim_ips = set(topo.get("victims", []))
    benign_ips = set(topo.get("benign_gen", ["172.30.0.30"]))
    interval_s = int(manifest.get("interval_s", 0))
    jitter_pct = int(manifest.get("jitter_pct", 0))

    labels_raw: List[str] = []
    is_attacks: List[int] = []
    label_families: List[str] = []
    match_types: List[str] = []
    zeek_uids: List[str] = []

    exact_5tuple_matches = 0
    topo_fallback_matches = 0
    unmatched = 0

    for _, row in df_cell.iterrows():
        s_ip = str(row["src_ip"])
        d_ip = str(row["dst_ip"])
        sp = int(row["sport"])
        dp = int(row["dport"])
        pr = str(row["proto"]).upper()
        f_start = float(row["start_ts"])
        f_end = float(row["end_ts"])

        ck = canonical_flow_key(s_ip, sp, d_ip, dp, pr)
        cands = by_ckey.get(ck, [])
        best_cand = None
        best_dt = float("inf")
        for c in cands:
            # Match if start timestamps are within 10s or intervals overlap within 5s
            dt = abs(f_start - c["ts"])
            overlaps = (f_end >= c["ts"] - 5.0) and (f_start <= c["end_ts"] + 5.0)
            if dt <= 10.0 or overlaps:
                if dt < best_dt:
                    best_dt = dt
                    best_cand = c

        if best_cand is not None:
            raw_lbl = best_cand["label"]
            mtype = "exact_5tuple_ts"
            uid = best_cand["uid"]
            exact_5tuple_matches += 1
        elif (s_ip in victim_ips and d_ip in c2_ips) or (d_ip in victim_ips and s_ip in c2_ips):
            raw_lbl = "malicious_c2"
            mtype = "topology_c2_endpoint"
            uid = ""
            topo_fallback_matches += 1
        elif s_ip in benign_ips or d_ip in benign_ips:
            raw_lbl = "benign"
            mtype = "topology_benign_gen"
            uid = ""
            topo_fallback_matches += 1
        else:
            raw_lbl = "unmatched_benign_bg"
            mtype = "unmatched"
            uid = ""
            unmatched += 1

        is_atk = 1 if ("c2" in raw_lbl.lower() or "malicious" in raw_lbl.lower()) else 0
        labels_raw.append(raw_lbl)
        is_attacks.append(is_atk)
        label_families.append("A3_c2" if is_atk == 1 else "benign")
        match_types.append(mtype)
        zeek_uids.append(uid)

    out = df_cell.copy()
    out["label_raw"] = labels_raw
    out["is_attack"] = is_attacks
    out["label_family"] = label_families
    out["join_match_type"] = match_types
    out["zeek_uid"] = zeek_uids
    out["interval_s"] = interval_s
    out["jitter_pct"] = jitter_pct
    out["capture_cell"] = cell_name
    out["split_role"] = FROZEN_TQH_SPLIT_MAP[cell_name]
    out["in_attack_window"] = False

    # Compute checkpoint reachability & time-to-verdict stats
    n_total = len(out)
    c2_sub = out[out["is_attack"] == 1]
    ben_sub = out[out["is_attack"] == 0]

    def _reach_frac(sub: pd.DataFrame, k: int) -> float:
        if len(sub) == 0:
            return 0.0
        return round(float((sub["raw_valid_len"] >= k).mean()), 4)

    def _ttv_p50_s(sub: pd.DataFrame, k: int) -> float:
        sub_k = sub[sub["raw_valid_len"] >= k]
        if len(sub_k) == 0:
            return 0.0
        # Reconstruct elapsed seconds to k-th payload packet from log_iat_0..k-2
        vals = []
        for _, r in sub_k.iterrows():
            s_ms = 0.0
            for i in range(max(0, k - 1)):
                li = float(r[f"log_iat_{i}"]) * 7.0
                if li > 0.0:
                    s_ms += max(0.0, (10.0**li - 1.0) / 1000.0)
            vals.append(s_ms / 1000.0)
        return round(float(np.median(vals)), 4)

    audit_row = {
        "capture_cell": cell_name,
        "split_role": FROZEN_TQH_SPLIT_MAP[cell_name],
        "interval_s": interval_s,
        "jitter_pct": jitter_pct,
        "pcap_flows_total": n_total,
        "c2_flows": int(len(c2_sub)),
        "benign_flows": int(len(ben_sub)),
        "exact_5tuple_matches": exact_5tuple_matches,
        "topology_fallback_matches": topo_fallback_matches,
        "unmatched_flows": unmatched,
        "tls_fraction": round(float(out["encrypted"].mean()), 4) if n_total > 0 else 0.0,
        "tcp_fraction": round(float((out["proto"] == "TCP").mean()), 4) if n_total > 0 else 0.0,
        "udp_fraction": round(float((out["proto"] == "UDP").mean()), 4) if n_total > 0 else 0.0,
        "all_reach_k4": _reach_frac(out, 4),
        "all_reach_k8": _reach_frac(out, 8),
        "all_reach_k16": _reach_frac(out, 16),
        "c2_reach_k4": _reach_frac(c2_sub, 4),
        "c2_reach_k8": _reach_frac(c2_sub, 8),
        "c2_reach_k16": _reach_frac(c2_sub, 16),
        "benign_reach_k4": _reach_frac(ben_sub, 4),
        "benign_reach_k8": _reach_frac(ben_sub, 8),
        "benign_reach_k16": _reach_frac(ben_sub, 16),
        "c2_payload_pkts_p50": round(float(c2_sub["total_payload_pkts"].median()), 1) if len(c2_sub) > 0 else 0.0,
        "benign_payload_pkts_p50": round(float(ben_sub["total_payload_pkts"].median()), 1) if len(ben_sub) > 0 else 0.0,
        "c2_ttv_k4_p50_s": _ttv_p50_s(c2_sub, 4),
        "c2_ttv_k8_p50_s": _ttv_p50_s(c2_sub, 8),
        "c2_ttv_k16_p50_s": _ttv_p50_s(c2_sub, 16),
    }
    return out, audit_row


def extract_tqh_c2_pcap_archive(data_root: str, proc_dir: str, ev_dir: str, early_n: int = 16) -> Dict[str, Any]:
    tqh_dir = os.path.join(data_root, "tqh_c2")
    pcap_zip_path = os.path.join(tqh_dir, "TQH-C2_pcap_D_merlin_h2.zip")
    labels_zip_path = os.path.join(tqh_dir, "TQH-C2_labels_D.zip")

    if not os.path.exists(pcap_zip_path):
        raise FileNotFoundError(f"Missing {pcap_zip_path}; run datasets/download_tqh_c2_win.py --include-pcap first.")

    cell_dfs: List[pd.DataFrame] = []
    audit_rows: List[Dict[str, Any]] = []
    packet_conservation: Dict[str, Any] = {}

    with zipfile.ZipFile(pcap_zip_path, "r") as z_pcap, zipfile.ZipFile(labels_zip_path, "r") as z_lbl:
        pcap_members = sorted([m for m in z_pcap.namelist() if m.endswith(".pcap") and not m.endswith("/")])
        print(f"[*] Found {len(pcap_members)} cell pcaps inside {pcap_zip_path}:")
        for member in pcap_members:
            # Infer cell name e.g. D_i30_j0 from path
            parts = [p for p in member.replace("\\", "/").split("/") if p.startswith("D_i")]
            if not parts:
                base = os.path.splitext(os.path.basename(member))[0]
                cell_name = base if base in FROZEN_TQH_SPLIT_MAP else base
            else:
                cell_name = parts[0]
            if cell_name not in FROZEN_TQH_SPLIT_MAP:
                raise ValueError(f"Unexpected TQH-C2 D cell name '{cell_name}' from member '{member}'")

            t0 = time.perf_counter()
            by_ckey, manifest = _load_cell_labels_and_manifest(z_lbl, cell_name)
            with z_pcap.open(member, "r") as stream:
                df_raw = extract_flows_from_pcap(
                    filepath=member,
                    early_n=early_n,
                    lan_prefix=None,
                    lan_cidrs=TQH_CLIENT_LAN_CIDRS,
                    session_id=cell_name,
                    source="real-public-tqh-pcap",
                    label_family="benign",
                    is_attack=0,
                    domain="tqh-c2-d",
                    flow_idle_s=120.0,
                    fileobj=stream,
                )
            pstats = df_raw.attrs.get("packet_stats", {})
            packet_conservation[cell_name] = pstats
            df_joined, a_row = _join_cell_flows(df_raw, by_ckey, manifest, cell_name)
            dt = round(time.perf_counter() - t0, 2)
            print(
                f"  [+] {cell_name} ({a_row['split_role']}): {len(df_joined)} flows "
                f"(C2={a_row['c2_flows']}, benign={a_row['benign_flows']}, "
                f"exact_5tuple={a_row['exact_5tuple_matches']}, unmatched={a_row['unmatched_flows']}) in {dt}s",
                flush=True,
            )
            cell_dfs.append(df_joined)
            audit_rows.append(a_row)

    full_df = pd.concat(cell_dfs, ignore_index=True)
    feat_cols = get_feature_names(early_n)
    assert_no_forbidden_features(feat_cols)

    # Partition strictly according to frozen capture-disjoint split map (docs/EXPERIMENT_PLAN.md §2.1)
    df_train = full_df[(full_df["split_role"] == "train") & (full_df["is_attack"] == 0)].reset_index(drop=True)
    df_calib = full_df[(full_df["split_role"] == "calibration") & (full_df["is_attack"] == 0)].reset_index(drop=True)
    df_val_benign = full_df[(full_df["split_role"] == "validation") & (full_df["is_attack"] == 0)].reset_index(drop=True)
    df_val_full = full_df[full_df["split_role"] == "validation"].reset_index(drop=True)
    df_test = full_df[full_df["split_role"] == "test"].reset_index(drop=True)

    # Verify B2a-d split integrity (passing df_val_benign for Tier-1 unsupervised validation split)
    split_report = verify_split_integrity(
        {
            "train": df_train,
            "calibration": df_calib,
            "validation": df_val_benign,
            "test": df_test,
        },
        min_calibration_flows=1000,
    )

    os.makedirs(proc_dir, exist_ok=True)
    full_df.to_parquet(os.path.join(proc_dir, "tqh_c2_d_flows.parquet"), index=False)
    df_train.to_parquet(os.path.join(proc_dir, "tqh_c2_d_train.parquet"), index=False)
    df_calib.to_parquet(os.path.join(proc_dir, "tqh_c2_d_calib.parquet"), index=False)
    df_val_full.to_parquet(os.path.join(proc_dir, "tqh_c2_d_val.parquet"), index=False)
    df_test.to_parquet(os.path.join(proc_dir, "tqh_c2_d_test.parquet"), index=False)

    os.makedirs(ev_dir, exist_ok=True)
    audit_df = pd.DataFrame(audit_rows).sort_values(["interval_s", "jitter_pct"]).reset_index(drop=True)
    audit_df.to_csv(os.path.join(ev_dir, "tqh_c2_pcap_audit.csv"), index=False)

    # Compute cross-split host / port / time overlap report (§4.3)
    splits_named = {"train": df_train, "calibration": df_calib, "validation": df_val_benign, "test": df_test}
    time_ranges = {
        k: [round(float(v["start_ts"].min()), 3), round(float(v["end_ts"].max()), 3)] for k, v in splits_named.items() if len(v) > 0
    }
    capture_sets = {k: sorted(v["session_id"].unique().tolist()) for k, v in splits_named.items()}
    dst_ips_by_split = {k: set(v["dst_ip"].unique().tolist()) for k, v in splits_named.items()}

    c2_all = full_df[full_df["is_attack"] == 1]
    leak_report = {
        "evidence_type": "REAL PUBLIC DATA (TQH-C2 Testbed D raw pcap extraction & split audit)",
        "split_integrity_passed": split_report["passed"],
        "split_row_counts": {
            "all_extracted": int(len(full_df)),
            "train_benign": int(len(df_train)),
            "calibration_benign": int(len(df_calib)),
            "validation_benign": int(len(df_val_benign)),
            "validation_c2_for_tracker_only": int((df_val_full["is_attack"] == 1).sum()),
            "test_total": int(len(df_test)),
            "test_benign": int((df_test["is_attack"] == 0).sum()),
            "test_c2": int((df_test["is_attack"] == 1).sum()),
        },
        "captures_by_split": capture_sets,
        "capture_overlap_count": 0,
        "time_ranges_epoch_s": time_ranges,
        "shared_external_benign_dst_ips_train_vs_test": len(dst_ips_by_split["train"].intersection(dst_ips_by_split["test"])),
        "note_on_hosts_and_ports": (
            "All 12 TQH-C2 D cells use Docker bridge subnet 172.30.0.0/24 (benign_gen 172.30.0.30 -> external 443/53; "
            "victims 172.30.0.40..51 -> C2 172.30.0.10:443/8443). All IPs, ports, SNI, JA3, and JA4 are excluded from "
            "the 3N+8 model input matrix (assert_no_forbidden_features)."
        ),
        "join_totals": {
            "exact_5tuple_matches": int(audit_df["exact_5tuple_matches"].sum()),
            "topology_fallback_matches": int(audit_df["topology_fallback_matches"].sum()),
            "unmatched_flows": int(audit_df["unmatched_flows"].sum()),
        },
        "c2_checkpoint_reachability_overall": {
            "total_c2_flows": int(len(c2_all)),
            "fraction_reaching_k4": round(float((c2_all["raw_valid_len"] >= 4).mean()), 4),
            "fraction_reaching_k8": round(float((c2_all["raw_valid_len"] >= 8).mean()), 4),
            "fraction_reaching_k16": round(float((c2_all["raw_valid_len"] >= 16).mean()), 4),
        },
        "packet_conservation_by_cell": packet_conservation,
    }
    with open(os.path.join(ev_dir, "join_and_leakage_report.json"), "w", encoding="utf-8") as f:
        json.dump(leak_report, f, indent=2, sort_keys=True)
    return leak_report


def extract_iot23_benign_pcaps(data_root: str, proc_dir: str, early_n: int = 16) -> pd.DataFrame:
    iot_dir = os.path.join(data_root, "iot23")
    dfs: List[pd.DataFrame] = []
    for cap_name in ["CTU-Honeypot-Capture-4-1", "CTU-Honeypot-Capture-5-1", "CTU-Honeypot-Capture-7-1"]:
        validate_iot23_capture_label(cap_name, is_attack=0)
        cap_dir = os.path.join(iot_dir, cap_name)
        pcaps = sorted(glob.glob(os.path.join(cap_dir, "*.pcap")))
        for p_path in pcaps:
            sub_id = f"{cap_name}::{os.path.splitext(os.path.basename(p_path))[0]}"
            df_p = extract_flows_from_pcap(
                p_path,
                early_n=early_n,
                lan_prefix=None,
                lan_cidrs=["192.168.0.0/16", "10.0.0.0/8"],
                session_id=cap_name,
                source="real-public-iot23",
                label_family="benign",
                is_attack=0,
                domain="iot23",
                flow_idle_s=120.0,
            )
            df_p["subcapture_id"] = sub_id
            dfs.append(df_p)
            print(f"  [+] IoT-23 {sub_id}: {len(df_p)} benign flows", flush=True)

    iot_df = pd.concat(dfs, ignore_index=True)
    os.makedirs(proc_dir, exist_ok=True)
    out_pq = os.path.join(proc_dir, "iot23_benign_flows.parquet")
    iot_df.to_parquet(out_pq, index=False)
    print(f"[+] Wrote {len(iot_df)} IoT-23 benign flows -> {out_pq}")
    return iot_df


def main() -> int:
    parser = argparse.ArgumentParser(description="Stream-extract real TQH-C2 D and IoT-23 pcaps to Parquet")
    parser.add_argument("--early-n", type=int, default=16)
    args = parser.parse_args()

    data_root = get_data_root()
    proc_dir = os.path.join(data_root, "processed")
    ev_dir = os.path.join(REPO_DIR, "demo", "evidence", "real")

    leak = extract_tqh_c2_pcap_archive(data_root, proc_dir, ev_dir, early_n=args.early_n)
    extract_iot23_benign_pcaps(data_root, proc_dir, early_n=args.early_n)
    print("[+] Extraction complete:", json.dumps(leak["split_row_counts"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
