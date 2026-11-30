#!/usr/bin/env python3
"""tests/test_real_pipeline_contract.py — Schema & range contract test on processed real Parquet tables (Prompt 10 §4.4).

Loads the first 200 rows of each processed table in `$IPS_DATA_ROOT/processed` and asserts:
  - Canonical `3N+8` (`N=16` -> `56`) feature columns exist, are finite, and lie within `[0.0, 1.5]`.
  - No forbidden shortcut columns leak into `get_feature_names(16)`.
  - `train` and `calibration` tables contain strictly `is_attack == 0` flows.
  - Capture IDs (`session_id`) are strictly disjoint across `train`, `calibration`, `validation`, and `test`.
Skips cleanly with an informative message when `$IPS_DATA_ROOT/processed` is absent (e.g., in hosted CI).
"""

from __future__ import annotations

import os

import numpy as np
import pandas as pd
import pytest

from ips.features import assert_no_forbidden_features, get_feature_names

DATA_ROOT = os.environ.get("IPS_DATA_ROOT", r"D:\ips_data")
PROC_DIR = os.path.join(DATA_ROOT, "processed")

REQUIRED_TABLES = [
    "tqh_c2_d_flows.parquet",
    "tqh_c2_d_train.parquet",
    "tqh_c2_d_calib.parquet",
    "tqh_c2_d_val.parquet",
    "tqh_c2_d_test.parquet",
    "iot23_benign_flows.parquet",
]


@pytest.mark.skipif(
    not all(os.path.exists(os.path.join(PROC_DIR, fn)) for fn in REQUIRED_TABLES),
    reason=f"Processed real-data tables not present under {PROC_DIR}; skipping local real-data contract check.",
)
def test_real_processed_tables_schema_ranges_and_split_disjointness():
    feat_cols = get_feature_names(16)
    assert len(feat_cols) == 56
    assert_no_forbidden_features(feat_cols)

    split_sessions = {}
    for fname in REQUIRED_TABLES:
        path = os.path.join(PROC_DIR, fname)
        df_full = pd.read_parquet(path)
        df = df_full.head(200)
        assert len(df) > 0, f"{fname} is empty"
        for col in ("src_ip", "dst_ip", "sport", "dport", "proto", "session_id", "is_attack", "raw_valid_len"):
            assert col in df.columns, f"Missing metadata column '{col}' in {fname}"
        for fc in feat_cols:
            assert fc in df.columns, f"Missing feature column '{fc}' in {fname}"

        X = df[feat_cols].to_numpy(dtype=np.float64)
        assert np.all(np.isfinite(X)), f"Non-finite feature values found in {fname}"
        assert float(X.min()) >= -1e-6 and float(X.max()) <= 1.5 + 1e-6, (
            f"Feature out of [0, 1.5] range in {fname}: min={X.min()}, max={X.max()}"
        )

        if fname in ("tqh_c2_d_train.parquet", "tqh_c2_d_calib.parquet", "iot23_benign_flows.parquet"):
            assert (df_full["is_attack"].astype(int) == 0).all(), f"Attack rows leaked into benign table {fname}"

        if fname in ("tqh_c2_d_train.parquet", "tqh_c2_d_calib.parquet", "tqh_c2_d_val.parquet", "tqh_c2_d_test.parquet"):
            split_sessions[fname] = set(df_full["session_id"].astype(str).unique())

    keys = list(split_sessions.keys())
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            overlap = split_sessions[keys[i]].intersection(split_sessions[keys[j]])
            assert not overlap, f"Capture leakage between {keys[i]} and {keys[j]}: {overlap}"
