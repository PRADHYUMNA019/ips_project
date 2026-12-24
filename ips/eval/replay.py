"""Pure helpers for replaying held-out flow tables over the testbed and scoring the same flows offline."""

from __future__ import annotations

from typing import Any

import numpy as np

from ips.features import build_early_vector

MAX_PAYLOAD = 1448  # one TCP segment at MTU 1500 with timestamps; larger sends would be split on the wire
MAX_GAP_MS = 30_000.0
CHECKPOINTS = (4, 8, 16)


def original_window(row: Any) -> tuple[list[int], list[int], list[float]]:
    """Recover payload sizes, directions and inter-arrival gaps (ms) from a normalised 16-packet flow-table row."""
    n = max(0, min(16, int(row["raw_valid_len"])))
    sizes = [int(round(float(row[f"size_{i}"]) * 1500.0)) for i in range(n)]
    dirs = [int(round(float(row[f"dir_{i}"]))) for i in range(n)]
    gaps = [max(0.0, (10.0 ** (float(row[f"log_iat_{i}"]) * 7.0) - 1.0) / 1000.0) for i in range(max(0, n - 1))]
    return sizes, dirs, gaps


def profile_from_row(row: Any, idx: int) -> dict[str, Any]:
    sizes, dirs, gaps = original_window(row)
    sent_sizes = [max(1, min(MAX_PAYLOAD, s)) for s in sizes]
    sent_gaps = [min(MAX_GAP_MS, g) for g in gaps]
    return {
        "idx": idx,
        "is_attack": int(row["is_attack"]),
        "capture": str(row["session_id"]),
        "sizes": sent_sizes,
        "dirs": dirs,
        "gaps_ms": [round(g, 4) for g in sent_gaps],
        "sizes_modified": sent_sizes != sizes,
        "gaps_capped": sent_gaps != gaps,
        "original": {"sizes": sizes, "gaps_ms": [round(g, 4) for g in gaps]},
    }


def score_window(engine: Any, sizes: list[int], dirs: list[int], gaps_ms: list[float]) -> dict[str, float]:
    """Offline score at every checkpoint the flow reaches, using the engine's own scorer."""
    out: dict[str, float] = {}
    for k in CHECKPOINTS:
        if len(sizes) < k:
            break
        vec = build_early_vector(sizes[:k], dirs[:k], gaps_ms[: k - 1], early_n=k)
        score, _recon, _ms = engine.score_vector(vec, ckpt_n=k)
        out[str(k)] = float(score)
    return out


def select_rows(df: Any, per_class: int, seed: int) -> list[int]:
    """Deterministic class-stratified sample of row positions, shuffled so classes are interleaved in time."""
    rng = np.random.default_rng(seed)
    labels = df["is_attack"].to_numpy(dtype=int)
    picked: list[int] = []
    for cls in (0, 1):
        pool = np.flatnonzero(labels == cls)
        take = min(per_class, len(pool))
        picked.extend(int(i) for i in rng.choice(pool, size=take, replace=False))
    order = rng.permutation(len(picked))
    return [picked[i] for i in order]


def flagged(scores: dict[str, float], thresholds: dict[str, float]) -> bool:
    """Early-drop rule used by the engine: anomalous at any reached checkpoint."""
    return any(score > thresholds[k] for k, score in scores.items())
