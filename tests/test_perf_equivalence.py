"""UNIT TEST: the faster code paths give exactly the same numbers as the straightforward ones."""

import math

import numpy as np
import pandas as pd

from ips.features import build_early_vector, build_valid_mask_matrix, get_feature_names, recompute_early_matrix_for_k
from traffic.replay_flows import select_profiles, to_send


def test_aggregates_match_numpy_bit_for_bit():
    rng = np.random.default_rng(0)
    for _ in range(3000):
        k = int(rng.choice([4, 8, 16]))
        gaps = list(10.0 ** rng.uniform(-4, 4, int(rng.integers(0, k))))
        vec = build_early_vector([100] * (len(gaps) + 1), [0] * (len(gaps) + 1), gaps, early_n=k)
        raw = [math.log10(1.0 + g * 1000.0) for g in gaps]
        want = (min(1.5, float(np.mean(raw)) / 7.0), min(1.5, float(np.std(raw)) / 3.0)) if raw else (0.0, 0.0)
        assert vec[3 * k + 4] == np.float32(want[0]) and vec[3 * k + 5] == np.float32(want[1])


def test_column_wise_rebuild_and_mask_match_row_by_row():
    rng = np.random.default_rng(1)
    rows, lengths = [], rng.integers(0, 17, 500)
    for v in lengths:
        sizes = list(rng.integers(1, 2000, v))
        rows.append(build_early_vector(sizes, list(rng.integers(0, 2, v)), list(10.0 ** rng.uniform(-4, 4, max(0, v - 1))), 16))
    df = pd.DataFrame(np.array(rows), columns=get_feature_names(16))
    df["raw_valid_len"] = lengths.astype(float)
    df.loc[::50, "raw_valid_len"] = np.nan
    for k in (4, 8):  # smaller windows than the frame was built at, so rows are rebuilt
        source = df
        want = []
        for _, row in source.iterrows():
            v = k if np.isnan(row["raw_valid_len"]) else min(int(row["raw_valid_len"]), k)
            sizes = [int(round(float(row.get(f"size_{i}", 0.0)) * 1500.0)) for i in range(v)]
            dirs = [int(round(float(row.get(f"dir_{i}", 0.0)))) for i in range(v)]
            gaps = [max(0.0, (10.0 ** (float(row.get(f"log_iat_{i}", 0.0)) * 7.0) - 1.0) / 1000.0) for i in range(max(0, v - 1))]
            want.append(build_early_vector(sizes, dirs, gaps, early_n=k))
        got = recompute_early_matrix_for_k(source, k)
        assert np.array_equal(got, np.array(want))
        assert np.array_equal(build_valid_mask_matrix(got), np.array([build_valid_mask_matrix(r) for r in got]))


def test_replay_cut_keeps_every_packet_a_model_reads():
    for n in range(0, 17):
        prof = {"idx": n, "is_attack": n % 2, "sizes": list(range(n)), "dirs": [0] * n, "gaps_ms": [1.0] * max(0, n - 1)}
        cut = to_send(prof)
        for k in (4, 8, 16):
            if n >= k:
                assert cut["sizes"][:k] == prof["sizes"][:k] and cut["gaps_ms"][: k - 1] == prof["gaps_ms"][: k - 1]
            else:
                assert len(cut["sizes"]) < k
        assert len(cut["sizes"]) in (0, 4, 8, 16)


def test_quick_subset_is_balanced():
    profiles = [{"idx": i, "is_attack": int(i >= 200)} for i in range(400)]
    chosen = select_profiles(profiles, 80)
    assert len(chosen) == 80 and sum(p["is_attack"] for p in chosen) == 40
    assert select_profiles(profiles, 0) is profiles
