"""Metadata-only feature policy, streaming dataset loaders, and chronological splitters (Prompt 13 B1/B2)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler

# Strictly forbidden columns (identifiers, host IPs, ports, raw timestamps, targets)
FORBIDDEN_COL_PATTERNS = (
    r"^src\s*_?ip$",
    r"^dst\s*_?ip$",
    r"^source\s*_?ip$",
    r"^destination\s*_?ip$",
    r"^srcaddr$",
    r"^dstaddr$",
    r"^src\s*_?port$",
    r"^dst\s*_?port$",
    r"^sport$",
    r"^dport$",
    r"^flow\s*_?id$",
    r"^session\s*_?id$",
    r"^capture\s*_?id$",
    r"^scenario$",
    r"^uid$",
    r"^timestamp$",
    r"^starttime$",
    r"^lasttime$",
    r"^label$",
    r"^attack_family$",
    r"^is_attack$",
    r"^stos$",
    r"^dtos$",
    r"^dir$",
    r"^state$",
)

# Allowed CIC-IDS2018 metadata-only columns (Dst Port intentionally excluded as port shortcut!)
CIC_SAFE_FEATURES: tuple[str, ...] = (
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Max",
    "Fwd Pkt Len Min",
    "Fwd Pkt Len Mean",
    "Fwd Pkt Len Std",
    "Bwd Pkt Len Max",
    "Bwd Pkt Len Min",
    "Bwd Pkt Len Mean",
    "Bwd Pkt Len Std",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Tot",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Tot",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Len",
    "Bwd Header Len",
    "Fwd Pkts/s",
    "Bwd Pkts/s",
    "Pkt Len Min",
    "Pkt Len Max",
    "Pkt Len Mean",
    "Pkt Len Std",
    "Pkt Len Var",
    "FIN Flag Cnt",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "PSH Flag Cnt",
    "ACK Flag Cnt",
    "URG Flag Cnt",
    "CWE Flag Count",
    "ECE Flag Cnt",
    "Down/Up Ratio",
    "Pkt Size Avg",
    "Fwd Seg Size Avg",
    "Bwd Seg Size Avg",
    "Fwd Byts/b Avg",
    "Fwd Pkts/b Avg",
    "Fwd Blk Rate Avg",
    "Bwd Byts/b Avg",
    "Bwd Pkts/b Avg",
    "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts",
    "Subflow Fwd Byts",
    "Subflow Bwd Pkts",
    "Subflow Bwd Byts",
    "Init Fwd Win Byts",
    "Init Bwd Win Byts",
    "Fwd Act Data Pkts",
    "Fwd Seg Size Min",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
    "proto_tcp",
    "proto_udp",
    "proto_other",
)

CTU13_SAFE_FEATURES: tuple[str, ...] = (
    "log_dur",
    "log_tot_pkts",
    "log_tot_bytes",
    "log_src_bytes",
    "log_dst_bytes",
    "bytes_per_pkt",
    "src_byte_ratio",
    "log_pkts_per_sec",
    "log_bytes_per_sec",
    "avg_src_bytes_per_pkt",
    "is_tcp",
    "is_udp",
    "is_icmp",
    "is_bidir",
    "state_has_s",
    "state_has_a",
    "state_has_f",
    "state_has_r",
)


def assert_no_forbidden_columns(columns: list[str] | tuple[str, ...]) -> None:
    """Raise ValueError if any leak-prone identifier, IP, port, timestamp, or label column is present."""
    for col in columns:
        norm = col.strip().lower()
        for pat in FORBIDDEN_COL_PATTERNS:
            if re.match(pat, norm):
                raise ValueError(f"Forbidden leaky column passed to Track B model: {col!r}")


def select_safe_features(df: pd.DataFrame, feature_names: tuple[str, ...] | list[str]) -> np.ndarray:
    """Extract float32 matrix using strictly vetted metadata-only columns."""
    assert_no_forbidden_columns(feature_names)
    mat = np.zeros((len(df), len(feature_names)), dtype=np.float32)
    for j, col in enumerate(feature_names):
        if col in df.columns:
            vals = pd.to_numeric(df[col], errors="coerce").to_numpy(dtype=np.float64)
            vals = np.where(np.isfinite(vals), vals, 0.0)
            mat[:, j] = np.clip(vals, -1e9, 1e9).astype(np.float32)
    return mat


def map_cic_family(raw_label: str) -> str:
    """Collapse CIC-IDS2018 fine-grained labels into 6 canonical attack families + Benign."""
    lbl = str(raw_label).strip().lower()
    if lbl == "benign":
        return "Benign"
    if "ftp-bruteforce" in lbl or "ssh-bruteforce" in lbl:
        return "BruteForce"
    if "ddos" in lbl:
        return "DDoS"
    if "dos" in lbl:
        return "DoS"
    if "web" in lbl or "xss" in lbl or "sql" in lbl:
        return "Web"
    if "infilt" in lbl:
        return "Infiltration"
    if "bot" in lbl:
        return "Bot"
    return "OtherAttack"


def load_cic_day_csv(
    csv_path: Path,
    day_id: str,
    max_benign: int = 50_000,
    max_per_family: int = 50_000,
    chunksize: int = 100_000,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Stream-load one CIC-IDS2018 daily CSV, clean artifacts, and keep chronological order."""
    stats: dict[str, Any] = {
        "file": csv_path.name,
        "day": day_id,
        "raw_rows": 0,
        "dup_headers_dropped": 0,
        "bad_ts_dropped": 0,
        "inf_nan_replaced": 0,
        "exact_dups_dropped": 0,
    }
    raw_base_cols = [c for c in CIC_SAFE_FEATURES if not c.startswith("proto_")]
    keep_chunks: list[pd.DataFrame] = []
    # Reservoir-free deterministic per-family cap after collecting metadata indices per chunk
    benign_parts: list[pd.DataFrame] = []
    attack_parts: dict[str, list[pd.DataFrame]] = {}

    for chunk in pd.read_csv(csv_path, chunksize=chunksize, low_memory=False):
        chunk.columns = [c.strip() for c in chunk.columns]
        stats["raw_rows"] += len(chunk)
        if "Label" not in chunk.columns:
            raise ValueError(f"Missing 'Label' column in {csv_path}")

        hdr_mask = chunk["Label"].astype(str).str.strip().str.lower() == "label"
        if hdr_mask.any():
            stats["dup_headers_dropped"] += int(hdr_mask.sum())
            chunk = chunk.loc[~hdr_mask].copy()
        if len(chunk) == 0:
            continue

        # Parse timestamp strictly for chronological sorting (never passed to model!)
        ts_series = pd.to_datetime(chunk["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
        if ts_series.isna().mean() > 0.2:
            ts_series = pd.to_datetime(chunk["Timestamp"], errors="coerce", dayfirst=True)
        bad_ts = ts_series.isna()
        if bad_ts.any():
            stats["bad_ts_dropped"] += int(bad_ts.sum())
            chunk = chunk.loc[~bad_ts].copy()
            ts_series = ts_series.loc[~bad_ts]
        if len(chunk) == 0:
            continue

        out = pd.DataFrame(index=chunk.index)
        out["ts_epoch"] = (ts_series.astype("int64") // 10**9).astype(np.int64)
        out["capture_id"] = day_id
        out["attack_family"] = chunk["Label"].astype(str).map(map_cic_family)
        out["is_attack"] = (out["attack_family"] != "Benign").astype(np.int8)

        proto = pd.to_numeric(chunk.get("Protocol", 0), errors="coerce").fillna(0).astype(np.int64)
        out["proto_tcp"] = (proto == 6).astype(np.float32)
        out["proto_udp"] = (proto == 17).astype(np.float32)
        out["proto_other"] = ((proto != 6) & (proto != 17)).astype(np.float32)

        for col in raw_base_cols:
            if col in chunk.columns:
                arr = pd.to_numeric(chunk[col], errors="coerce").to_numpy(dtype=np.float64)
                bad = ~np.isfinite(arr)
                if bad.any():
                    stats["inf_nan_replaced"] += int(bad.sum())
                    arr[bad] = 0.0
                out[col] = np.clip(arr, -1e9, 1e9).astype(np.float32)
            else:
                out[col] = np.float32(0.0)

        out["src_host"] = day_id  # day CSVs omit client IPs; tracked explicitly
        b_df = out[out["is_attack"] == 0]
        if len(b_df) > 0:
            benign_parts.append(b_df)
        for fam, f_df in out[out["is_attack"] == 1].groupby("attack_family"):
            attack_parts.setdefault(str(fam), []).append(f_df)

    # Deduplicate exact feature rows within day before strided sampling
    def _cap_chronological(parts: list[pd.DataFrame], cap: int) -> pd.DataFrame:
        if not parts:
            return pd.DataFrame()
        full = pd.concat(parts, ignore_index=True)
        before = len(full)
        full = full.drop_duplicates(subset=["ts_epoch", *CIC_SAFE_FEATURES], keep="first")
        stats["exact_dups_dropped"] += before - len(full)
        full = full.sort_values("ts_epoch", kind="mergesort").reset_index(drop=True)
        if len(full) > cap:
            idx = np.linspace(0, len(full) - 1, cap, dtype=np.int64)
            full = full.iloc[idx].reset_index(drop=True)
        return full

    b_capped = _cap_chronological(benign_parts, max_benign)
    if len(b_capped) > 0:
        keep_chunks.append(b_capped)
    fam_counts: dict[str, int] = {"Benign": len(b_capped)}
    for fam, parts in sorted(attack_parts.items()):
        a_capped = _cap_chronological(parts, max_per_family)
        keep_chunks.append(a_capped)
        fam_counts[fam] = len(a_capped)

    combined = pd.concat(keep_chunks, ignore_index=True) if keep_chunks else pd.DataFrame()
    if len(combined) > 0:
        combined = combined.sort_values("ts_epoch", kind="mergesort").reset_index(drop=True)
    stats["retained_rows"] = len(combined)
    stats["family_counts"] = fam_counts
    return combined, stats


def load_ctu13_binetflow(
    path: Path,
    scenario_id: str,
    botnet_family: str,
    max_normal: int = 50_000,
    max_botnet: int = 50_000,
    chunksize: int = 100_000,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Stream-load one CTU-13 .binetflow file, drop Background, and derive safe numeric features."""
    stats: dict[str, Any] = {
        "file": path.name,
        "scenario": scenario_id,
        "family": botnet_family,
        "raw_rows": 0,
        "background_dropped": 0,
    }
    normal_parts: list[pd.DataFrame] = []
    bot_parts: list[pd.DataFrame] = []

    for chunk in pd.read_csv(path, chunksize=chunksize, low_memory=False):
        chunk.columns = [c.strip() for c in chunk.columns]
        stats["raw_rows"] += len(chunk)
        lbl = chunk["Label"].astype(str)
        is_bot = lbl.str.contains("Botnet", case=False, na=False)
        is_norm = lbl.str.contains("Normal", case=False, na=False) & ~is_bot
        keep_mask = is_bot | is_norm
        stats["background_dropped"] += int((~keep_mask).sum())
        sub = chunk.loc[keep_mask].copy()
        if len(sub) == 0:
            continue

        ts = pd.to_datetime(sub["StartTime"], errors="coerce")
        valid_ts = ~ts.isna()
        sub = sub.loc[valid_ts].copy()
        ts = ts.loc[valid_ts]
        if len(sub) == 0:
            continue

        dur = pd.to_numeric(sub["Dur"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
        tot_p = pd.to_numeric(sub["TotPkts"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
        tot_b = pd.to_numeric(sub["TotBytes"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
        src_b = pd.to_numeric(sub["SrcBytes"], errors="coerce").fillna(0.0).clip(lower=0.0).to_numpy(dtype=np.float64)
        dst_b = np.maximum(0.0, tot_b - src_b)
        safe_p = np.maximum(tot_p, 1.0)
        safe_b = np.maximum(tot_b, 1.0)
        safe_d = np.maximum(dur, 1e-4)

        proto = sub["Proto"].astype(str).str.lower()
        state = sub["State"].astype(str).str.upper()
        direction = sub["Dir"].astype(str)

        out = pd.DataFrame(index=sub.index)
        out["ts_epoch"] = (ts.astype("int64") // 10**9).astype(np.int64)
        out["capture_id"] = scenario_id
        out["src_host"] = sub["SrcAddr"].astype(str).map(lambda x: hashlib.sha256(x.encode()).hexdigest()[:10])
        out["is_attack"] = is_bot.loc[sub.index].astype(np.int8)
        out["attack_family"] = np.where(out["is_attack"] == 1, botnet_family, "Benign")

        out["log_dur"] = np.log1p(dur).astype(np.float32)
        out["log_tot_pkts"] = np.log1p(tot_p).astype(np.float32)
        out["log_tot_bytes"] = np.log1p(tot_b).astype(np.float32)
        out["log_src_bytes"] = np.log1p(src_b).astype(np.float32)
        out["log_dst_bytes"] = np.log1p(dst_b).astype(np.float32)
        out["bytes_per_pkt"] = np.clip(tot_b / safe_p, 0.0, 1e6).astype(np.float32)
        out["src_byte_ratio"] = np.clip(src_b / safe_b, 0.0, 1.0).astype(np.float32)
        out["log_pkts_per_sec"] = np.log1p(np.clip(tot_p / safe_d, 0.0, 1e9)).astype(np.float32)
        out["log_bytes_per_sec"] = np.log1p(np.clip(tot_b / safe_d, 0.0, 1e12)).astype(np.float32)
        out["avg_src_bytes_per_pkt"] = np.clip(src_b / safe_p, 0.0, 1e6).astype(np.float32)
        out["is_tcp"] = (proto == "tcp").astype(np.float32)
        out["is_udp"] = (proto == "udp").astype(np.float32)
        out["is_icmp"] = proto.str.contains("icmp", na=False).astype(np.float32)
        out["is_bidir"] = direction.str.contains("<->", regex=False, na=False).astype(np.float32)
        out["state_has_s"] = state.str.contains("S", regex=False, na=False).astype(np.float32)
        out["state_has_a"] = state.str.contains("A", regex=False, na=False).astype(np.float32)
        out["state_has_f"] = state.str.contains("F", regex=False, na=False).astype(np.float32)
        out["state_has_r"] = state.str.contains("R", regex=False, na=False).astype(np.float32)

        n_df = out[out["is_attack"] == 0]
        b_df = out[out["is_attack"] == 1]
        if len(n_df) > 0:
            normal_parts.append(n_df)
        if len(b_df) > 0:
            bot_parts.append(b_df)

    def _cap(parts: list[pd.DataFrame], cap: int) -> pd.DataFrame:
        if not parts:
            return pd.DataFrame()
        df = pd.concat(parts, ignore_index=True).sort_values("ts_epoch", kind="mergesort").reset_index(drop=True)
        if len(df) > cap:
            idx = np.linspace(0, len(df) - 1, cap, dtype=np.int64)
            df = df.iloc[idx].reset_index(drop=True)
        return df

    n_cap = _cap(normal_parts, max_normal)
    b_cap = _cap(bot_parts, max_botnet)
    both = [d for d in (n_cap, b_cap) if len(d) > 0]
    combined = (
        pd.concat(both, ignore_index=True).sort_values("ts_epoch", kind="mergesort").reset_index(drop=True) if both else pd.DataFrame()
    )
    stats["normal_retained"] = len(n_cap)
    stats["botnet_retained"] = len(b_cap)
    return combined, stats


def chronological_split_by_capture(
    df: pd.DataFrame,
    train_frac: float = 0.60,
    val_frac: float = 0.20,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Split each capture chronologically (60% train, 20% val, 20% test) with zero temporal overlap."""
    train_parts: list[pd.DataFrame] = []
    val_parts: list[pd.DataFrame] = []
    test_parts: list[pd.DataFrame] = []
    for _, grp in df.groupby("capture_id", sort=True):
        g = grp.sort_values("ts_epoch", kind="mergesort").reset_index(drop=True)
        n = len(g)
        i1 = int(n * train_frac)
        i2 = int(n * (train_frac + val_frac))
        train_parts.append(g.iloc[:i1])
        val_parts.append(g.iloc[i1:i2])
        test_parts.append(g.iloc[i2:])
    tr = pd.concat(train_parts, ignore_index=True) if train_parts else pd.DataFrame()
    va = pd.concat(val_parts, ignore_index=True) if val_parts else pd.DataFrame()
    te = pd.concat(test_parts, ignore_index=True) if test_parts else pd.DataFrame()
    return tr, va, te


def fit_scaler_and_transform(
    X_train: np.ndarray,
    *others: np.ndarray,
    clip_abs: float = 10.0,
) -> tuple[RobustScaler, list[np.ndarray]]:
    """Fit RobustScaler strictly on X_train and transform all splits with clipping."""
    scaler = RobustScaler()
    scaler.fit(X_train)
    out = [np.clip(scaler.transform(X_train), -clip_abs, clip_abs).astype(np.float32)]
    for arr in others:
        out.append(np.clip(scaler.transform(arr), -clip_abs, clip_abs).astype(np.float32))
    return scaler, out
