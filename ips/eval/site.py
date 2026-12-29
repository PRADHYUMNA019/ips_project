"""Features and flows from engine event logs, shared by site training and its evaluation."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from ips.eval.linux_pack import load_jsonl
from ips.features import build_early_vector
from ips.models.eval_offline import score_onnx_model

CHECKPOINTS = (4, 8, 16)


def event_vector(event: dict, k: int) -> np.ndarray:
    """The vector the live engine builds for this event at checkpoint k."""
    iat_ms = [float(x) / 1e6 for x in event["iat_ns"][: k - 1]]
    return build_early_vector(event["sizes"][:k], event["dirs"][:k], iat_ms, early_n=k)


def read_flows(paths: list[Path], initiator_ip: str | None = None, exclude_ip: str | None = None) -> dict[tuple, dict[int, np.ndarray]]:
    """(file, initiator ip, initiator port, first timestamp) -> {checkpoint: feature vector}, in capture order."""
    flows: dict[tuple, dict[int, np.ndarray]] = {}
    for n, path in enumerate(paths):
        for event in load_jsonl(path):
            ip = event.get("initiator_ip")
            idx = int(event.get("checkpoint_idx", -1))
            if not 0 <= idx < len(CHECKPOINTS) or (initiator_ip and ip != initiator_ip) or (exclude_ip and ip == exclude_ip):
                continue
            k = CHECKPOINTS[idx]
            if int(event.get("valid_len", 0)) < k:
                continue
            key = (n, ip, event.get("initiator_port"), event.get("first_ts_ns"))
            flows.setdefault(key, {})[k] = event_vector(event, k)
    return flows


def stack(flows: list[dict[int, np.ndarray]], k: int) -> np.ndarray:
    rows = [f[k] for f in flows if k in f]
    return np.stack(rows) if rows else np.empty((0, 3 * k + 8), dtype=np.float32)


def score_each(onnx_path: str, x: np.ndarray) -> np.ndarray:
    """Score one flow at a time, as the live engine does.

    The INT8 models pick their activation scale from the whole input, so scoring a batch gives slightly
    different numbers from scoring each flow alone.
    """
    return np.array([score_onnx_model(onnx_path, x[i : i + 1])[0] for i in range(len(x))], dtype=np.float64)
