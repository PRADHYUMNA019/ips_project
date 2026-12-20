"""Zero-leakage and forbidden-column enforcement tests (Prompt 13 E1)."""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest

from ips.data.build_splits import verify_split_integrity
from ips.features import assert_no_forbidden_features, get_feature_names
from ips.synopsis_track.features import (
    CIC_SAFE_FEATURES,
    CTU13_SAFE_FEATURES,
    assert_no_forbidden_columns,
    chronological_split_by_capture,
)


def test_tracka_split_integrity_rejects_attack_in_train_or_calib() -> None:
    cols = get_feature_names(16)
    assert_no_forbidden_features(cols)
    base = {c: 0.1 for c in cols}
    tr = pd.DataFrame([{**base, "session_id": "s1", "is_attack": 0, "label_family": "benign", "in_attack_window": 0}])
    ca_bad = pd.DataFrame([{**base, "session_id": "s2", "is_attack": 1, "label_family": "A3_c2", "in_attack_window": 1}])
    va = pd.DataFrame([{**base, "session_id": "s3", "is_attack": 0, "label_family": "benign", "in_attack_window": 0}])
    te = pd.DataFrame([{**base, "session_id": "s4", "is_attack": 1, "label_family": "A3_c2", "in_attack_window": 1}])
    with pytest.raises((ValueError, AssertionError)):
        verify_split_integrity({"train": tr, "calibration": ca_bad, "validation": va, "test": te}, min_calibration_flows=1)


def test_tracka_split_integrity_rejects_session_overlap() -> None:
    cols = get_feature_names(16)
    base = {c: 0.1 for c in cols}
    tr = pd.DataFrame([{**base, "session_id": "s_shared", "is_attack": 0, "label_family": "benign", "in_attack_window": 0}])
    ca = pd.DataFrame([{**base, "session_id": "s2", "is_attack": 0, "label_family": "benign", "in_attack_window": 0}])
    va = pd.DataFrame([{**base, "session_id": "s3", "is_attack": 0, "label_family": "benign", "in_attack_window": 0}])
    te = pd.DataFrame([{**base, "session_id": "s_shared", "is_attack": 1, "label_family": "A3_c2", "in_attack_window": 1}])
    with pytest.raises((ValueError, AssertionError)):
        verify_split_integrity({"train": tr, "calibration": ca, "validation": va, "test": te}, min_calibration_flows=1)


def test_trackb_fit_features_exclude_test_indices_and_leaky_cols() -> None:
    assert_no_forbidden_columns(CIC_SAFE_FEATURES)
    assert_no_forbidden_columns(CTU13_SAFE_FEATURES)
    df = pd.DataFrame(
        {
            "capture_id": ["day1"] * 50,
            "ts_epoch": np.arange(50, dtype=np.int64),
            "is_attack": np.array([0] * 40 + [1] * 10, dtype=np.int8),
            "f0": np.linspace(0.0, 1.0, 50, dtype=np.float32),
        }
    )
    tr, va, te = chronological_split_by_capture(df, 0.6, 0.2)
    assert set(tr["ts_epoch"]).isdisjoint(set(te["ts_epoch"]))
    assert set(va["ts_epoch"]).isdisjoint(set(te["ts_epoch"]))
    assert int(tr["ts_epoch"].max()) < int(va["ts_epoch"].min()) < int(te["ts_epoch"].min())
