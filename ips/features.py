#!/usr/bin/env python3
"""
ips/features.py — Canonical shared feature extraction for early-flow anomaly detection.

This module is the SINGLE SOURCE OF TRUTH for early-flow feature extraction,
shared identically between the offline training pipeline and online eBPF engine.

# Features extracted for early-window N payload-bearing packets (FEATURE_SCHEMA_VERSION = 2):
#   - sizes[N]: normalized payload bytes (min(1500, sz) / 1500.0) in [0, 1]
#   - dirs[N]: binary direction (0 = LAN->WAN / Client->Server, 1 = WAN->LAN) in {0, 1}
#   - log_iats[N-1]: min(1.5, log10(1 + iat_us) / 7.0) in [0, 1.5]
#   - Aggregate statistics (each bounded in [0, 1.5]):
#       - bytes_up, bytes_down, pkts_up, pkts_down, frac_upstream
#       - mean_log_iat / 7.0, std_log_iat / 3.0
#       - first_payload_size
#       - valid_len (actual payload packets observed / N)
#
# SHORTCUT-LEARNING GUARD:
#   IP addresses, MAC addresses, and Port numbers are strictly EXCLUDED
#   to prevent artificial separation of classes by service port.
"""

import math
from typing import List
import numpy as np

FEATURE_SCHEMA_VERSION = 2
LOG_IAT_SCALE = 7.0
FEATURE_CLIP_MAX = 1.5

FORBIDDEN_COLUMNS = {
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "sport",
    "dport",
    "ip_src",
    "ip_dst",
    "mac_src",
    "mac_dst",
    "ip_a",
    "ip_b",
    "port_a",
    "port_b",
    "proto",
    "start_ts",
    "end_ts",
    "instance",
    "session_id",
    "source",
    "label_family",
    "is_attack",
    "encrypted",
    "domain",
    "raw_valid_len",
    "device_id",
    "device_class",
}

METADATA_COLUMNS = [
    "src_ip",
    "dst_ip",
    "sport",
    "dport",
    "proto",
    "start_ts",
    "end_ts",
    "instance",
    "session_id",
    "source",
    "label_family",
    "is_attack",
    "encrypted",
    "domain",
]

FEATURE_NAMES_BASE = [
    "bytes_up",
    "bytes_down",
    "pkts_up",
    "pkts_down",
    "frac_upstream",
    "mean_log_iat",
    "std_log_iat",
    "first_payload_size",
    "valid_len",
]


def get_feature_names(early_n: int = 12) -> List[str]:
    """Return ordered list of feature column names for window size N."""
    cols = []
    for i in range(early_n):
        cols.append(f"size_{i}")
    for i in range(early_n):
        cols.append(f"dir_{i}")
    for i in range(early_n - 1):
        cols.append(f"log_iat_{i}")
    cols.extend(FEATURE_NAMES_BASE)
    return cols


def _numpy_order_sum(values: List[float]) -> float:
    """Sum in the order np.sum/np.mean/np.std use, so results match them bit for bit."""
    if len(values) > 128:  # numpy splits longer lists differently; no window is that long today
        return float(np.sum(values))
    if len(values) < 8:
        return _sum_in_order(values, 0.0)
    r = list(values[:8])
    end = len(values) - len(values) % 8
    for i in range(8, end, 8):
        for j in range(8):
            r[j] += values[i + j]
    total = ((r[0] + r[1]) + (r[2] + r[3])) + ((r[4] + r[5]) + (r[6] + r[7]))
    return _sum_in_order(values[end:], total)


def _sum_in_order(values: List[float], start: float) -> float:
    """Plain left-to-right addition (the built-in sum() compensates on Python 3.12+, numpy does not)."""
    for v in values:
        start += v
    return start


def build_early_vector(sizes: List[int], dirs: List[int], iat_ms_list: List[float], early_n: int = 12) -> np.ndarray:
    """Build a fixed-dimension normalized feature vector for a flow.

    Args:
        sizes: Payload sizes in bytes (length <= N)
        dirs: Direction flags (0 or 1, length <= N)
        iat_ms_list: Inter-packet arrival times in ms (length <= N-1)
        early_n: Expected window size N

    Returns:
        1D numpy array of float32 features of length 3*N + 8
    """
    n = early_n
    valid_len = min(len(sizes), n)
    # one Python list, converted to float32 once (this runs for every live decision)
    out = [0.0] * (3 * n + 8)

    bytes_up = 0.0
    bytes_down = 0.0
    pkts_up = 0.0
    pkts_down = 0.0
    for i in range(valid_len):
        sz = float(sizes[i])
        out[i] = min(1500.0, sz) / 1500.0  # normalized size
        out[n + i] = float(dirs[i])  # direction
        if dirs[i] == 0:
            bytes_up += sz
            pkts_up += 1.0
        else:
            bytes_down += sz
            pkts_down += 1.0

    # Log-IATs (ms -> us, log10, scaled by /7.0 and clipped to [0, 1.5])
    valid_iats = []
    for i in range(min(len(iat_ms_list), n - 1)):
        iat_us = max(0.0, float(iat_ms_list[i]) * 1000.0)
        v_raw = math.log10(1.0 + iat_us)
        out[2 * n + i] = min(1.5, v_raw / 7.0)
        valid_iats.append(v_raw)

    total_bytes = bytes_up + bytes_down
    count = len(valid_iats)
    mean_log_iat = _numpy_order_sum(valid_iats) / count if count else 0.0
    std_log_iat = math.sqrt(_numpy_order_sum([(v - mean_log_iat) * (v - mean_log_iat) for v in valid_iats]) / count) if count else 0.0

    out[3 * n - 1 :] = (
        min(1.5, bytes_up / 15000.0),
        min(1.5, bytes_down / 15000.0),
        pkts_up / float(n),
        pkts_down / float(n),
        (bytes_up / total_bytes) if total_bytes > 0 else 0.5,
        min(1.5, mean_log_iat / 7.0),  # normalized by log10(10^7 us = 10s), clipped at 1.5
        min(1.5, std_log_iat / 3.0),
        (min(1500.0, float(sizes[0])) / 1500.0) if valid_len > 0 else 0.0,
        float(valid_len) / float(n),
    )
    return np.array(out, dtype=np.float32)


def assert_no_forbidden_features(feature_names: List[str]):
    """Guard against shortcut learning: verify forbidden columns are absent."""
    lower_names = {c.lower() for c in feature_names}
    inter = lower_names.intersection(FORBIDDEN_COLUMNS)
    if inter:
        raise ValueError(f"CRITICAL SHORTCUT LEARNING VIOLATION: Forbidden features found: {inter}")


def split_metadata_and_features(df, early_n: int = 12):
    """
    Separate a flow DataFrame into (metadata_df, X_features_ndarray, feature_names).
    Strictly asserts that no metadata or forbidden columns enter X_features_ndarray (B3).
    """
    feat_cols = get_feature_names(early_n)
    assert_no_forbidden_features(feat_cols)
    missing = [c for c in feat_cols if c not in df.columns]
    if missing:
        raise KeyError(f"DataFrame is missing required feature columns for early_n={early_n}: {missing[:5]}")

    meta_cols = [c for c in df.columns if c not in feat_cols]
    meta_df = df[meta_cols].copy()
    x_mat = df[feat_cols].to_numpy(dtype=np.float32)
    return meta_df, x_mat, feat_cols


def recompute_early_matrix_for_k(df, k: int) -> np.ndarray:
    """
    Build the [M, 3*k + 8] feature matrix for any sub-window / checkpoint k
    from a canonical flow DataFrame (or raw size/dir/iat DataFrame).
    """
    feat_cols_k = get_feature_names(k)
    assert_no_forbidden_features(feat_cols_k)

    # If df was already built at exact window k, return directly
    if all(c in df.columns for c in feat_cols_k) and f"size_{k}" not in df.columns and "log_iat_0" in df.columns:
        return df[feat_cols_k].to_numpy(dtype=np.float32)

    if "log_iat_0" in df.columns:
        return _rebuild_normalized(df, k)

    rows = []
    for _, row in df.iterrows():
        raw_vlen = int(row.get("raw_valid_len", k)) if "raw_valid_len" in row and not np.isnan(row["raw_valid_len"]) else k
        vlen = min(raw_vlen, k)
        sizes = [int(row[f"size_{i}"]) for i in range(vlen) if f"size_{i}" in row]
        dirs = [int(row.get(f"dir_{i}", 0)) for i in range(len(sizes))]
        iats_ms = [float(row.get(f"iat_{i}", 0.0)) for i in range(max(0, len(sizes) - 1))]
        rows.append(build_early_vector(sizes, dirs, iats_ms, early_n=k))

    return np.array(rows, dtype=np.float32) if rows else np.zeros((0, 3 * k + 8), dtype=np.float32)


_pow10 = np.frompyfunc(lambda e: 10.0**e, 1, 1)
_log10 = np.frompyfunc(math.log10, 1, 1)


def _rebuild_normalized(df, k: int) -> np.ndarray:
    """Column-wise version of rebuilding each row with build_early_vector from already-normalized features."""
    m = len(df)
    out = np.zeros((m, 3 * k + 8), dtype=np.float32)
    if m == 0:
        return out

    def matrix(prefix: str, width: int) -> np.ndarray:
        cols = [df[f"{prefix}_{i}"].to_numpy(dtype=np.float64) if f"{prefix}_{i}" in df.columns else np.zeros(m) for i in range(width)]
        return np.column_stack(cols) if cols else np.zeros((m, 0))

    if "raw_valid_len" in df.columns:
        raw = df["raw_valid_len"].to_numpy(dtype=np.float64)
        vlen = np.clip(np.where(np.isnan(raw), k, np.trunc(raw)), 0, k).astype(np.int64)
    else:
        vlen = np.full(m, k, dtype=np.int64)
    active = np.arange(k) < vlen[:, None]
    n_iat = np.maximum(vlen - 1, 0)
    iat_active = np.arange(k - 1) < n_iat[:, None]

    size_n, dir_n, log_n = matrix("size", k), matrix("dir", k), matrix("log_iat", k - 1)
    if not (np.isfinite(size_n[active]).all() and np.isfinite(dir_n[active]).all()):
        raise ValueError("non-finite size_/dir_ value inside a flow's valid window")
    sizes = np.where(active, np.rint(np.nan_to_num(size_n) * 1500.0), 0.0)
    dirs = np.where(active, np.rint(np.nan_to_num(dir_n)), 0.0)

    # undo the log scaling, then apply it again exactly as build_early_vector does
    # Python's own ** and log10, element by element: numpy's versions can differ in the last bit
    ms = (np.asarray(_pow10(log_n * 7.0), dtype=np.float64) - 1.0) / 1000.0
    ms = np.where(ms > 0.0, ms, 0.0)
    v_raw = np.where(iat_active, np.asarray(_log10(1.0 + ms * 1000.0), dtype=np.float64), 0.0)

    capped = np.minimum(1500.0, sizes)
    up = active & (dirs == 0)
    down = active & (dirs != 0)
    bytes_up = np.where(up, sizes, 0.0).sum(axis=1)
    bytes_down = np.where(down, sizes, 0.0).sum(axis=1)
    total = bytes_up + bytes_down

    mean = np.zeros(m)
    std = np.zeros(m)
    for count in np.unique(n_iat[n_iat > 0]):  # same length together, so numpy sums exactly as per row
        sel = n_iat == count
        block = np.ascontiguousarray(v_raw[sel, :count])
        mean[sel] = block.mean(axis=1)
        std[sel] = block.std(axis=1)

    out[:, :k] = capped / 1500.0
    out[:, k : 2 * k] = dirs
    out[:, 2 * k : 3 * k - 1] = np.where(iat_active, np.minimum(1.5, v_raw / 7.0), 0.0)
    agg = 3 * k - 1
    out[:, agg + 0] = np.minimum(1.5, bytes_up / 15000.0)
    out[:, agg + 1] = np.minimum(1.5, bytes_down / 15000.0)
    out[:, agg + 2] = up.sum(axis=1) / float(k)
    out[:, agg + 3] = down.sum(axis=1) / float(k)
    out[:, agg + 4] = np.where(total > 0, bytes_up / np.where(total > 0, total, 1.0), 0.5)
    out[:, agg + 5] = np.minimum(1.5, mean / 7.0)
    out[:, agg + 6] = np.minimum(1.5, std / 3.0)
    out[:, agg + 7] = np.where(vlen > 0, capped[:, 0] / 1500.0, 0.0)
    out[:, agg + 8] = vlen / float(k)
    return out


def build_valid_mask_matrix(x: np.ndarray, expected_early_n: int | None = None) -> np.ndarray:
    """
    Build a binary feature mask (1.0 for active features < valid_len, 0.0 for padded features >= valid_len)
    for a 1D (3N+8,) or 2D (B, 3N+8) early-flow feature array (Prompt 6 §7 / C1 / BUG-01).

    Raises ValueError if feature dimension is not 3*N + 8 (N >= 1) or if normalized valid_len
    in the final column is NaN or outside [0.0, 1.0001] (no silent all-ones fallback).
    """
    arr = np.asarray(x, dtype=np.float32)
    is_1d = arr.ndim == 1
    if is_1d:
        arr = arr.reshape(1, -1)
    if arr.ndim != 2:
        raise ValueError(f"Expected 1D or 2D feature array, got shape {arr.shape}")

    b, d = arr.shape
    if (d - 8) <= 0 or (d - 8) % 3 != 0:
        raise ValueError(f"Feature dimension d={d} does not match canonical 3*N + 8 early-flow schema; cannot infer valid_len mask.")

    early_n = (d - 8) // 3
    if expected_early_n is not None and early_n != int(expected_early_n):
        raise ValueError(f"Feature dimension d={d} implies early_n={early_n}, expected early_n={expected_early_n}.")

    if b == 0:
        empty = np.ones((0, d), dtype=np.float32)
        return empty[0] if is_1d else empty

    norm_vlens = arr[:, -1]
    if not np.all(np.isfinite(norm_vlens)) or np.any(norm_vlens < -1e-6) or np.any(norm_vlens > 1.0001):
        raise ValueError(
            f"Invalid normalized valid_len in last column (expected in [0.0, 1.0], got min={np.nanmin(norm_vlens):.4f}, "
            f"max={np.nanmax(norm_vlens):.4f})."
        )

    lengths = np.clip(np.rint(norm_vlens.astype(np.float64) * early_n), 0, early_n).astype(np.int64)
    active = np.arange(early_n) < lengths[:, None]
    mask = np.ones((b, d), dtype=np.float32)
    mask[:, :early_n] = active  # sizes
    mask[:, early_n : 2 * early_n] = active  # dirs
    mask[:, 2 * early_n : 3 * early_n - 1] = active[:, 1:]  # log_iats: one fewer than packets

    return mask[0] if is_1d else mask
