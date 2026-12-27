"""Threshold adaptation inside the live engine: off (default), unguarded, or guarded.

`unguarded` is the naive baseline that a poisoning attacker exploits. `guarded` applies the G1-G4 checks of
ips/drift/guard.py to the same stream. One guard runs per (device class, checkpoint).
Added after the pre-registration, so the registered live tests run with adaptation off.
"""

from __future__ import annotations

import json
import os
from typing import Any

import numpy as np

from ips.drift.guard import GuardConfig, PoisoningAwareDriftGuard

MODES = ("off", "unguarded", "guarded")


class LiveDriftAdapter:
    def __init__(
        self,
        mode: str,
        thresholds: dict[int, float],
        anchor_scores: dict[int, np.ndarray],
        ip_to_class: dict[str, str],
        canary_scores: dict[int, np.ndarray] | None = None,
        target_fpr: float = 0.01,
        window: int = 8,
    ):
        if mode not in ("unguarded", "guarded"):
            raise ValueError(f"adaptation mode must be 'unguarded' or 'guarded', got {mode!r}")
        self.mode = mode
        self.initial = dict(thresholds)
        self.anchor = anchor_scores
        self.canary = canary_scores or {}
        self.ip_to_class = ip_to_class
        self.target_fpr = target_fpr
        self.window = max(2, int(window))
        self.guards: dict[tuple[str, int], PoisoningAwareDriftGuard] = {}
        self.buffers: dict[tuple[str, int], list[dict[str, Any]]] = {}
        self.last_seen_ns: dict[str, int] = {}
        self.log: list[dict[str, Any]] = []

    def threshold(self, ip: str, k: int) -> float:
        guard = self.guards.get((self.ip_to_class.get(ip, "global"), k))
        return guard.threshold if guard else self.initial[k]

    def _guard(self, cls: str, k: int) -> PoisoningAwareDriftGuard:
        key = (cls, k)
        if key not in self.guards:
            # Unregistered sources form no class, so the cross-device check (G2) can never pass for them.
            members = [ip for ip, c in self.ip_to_class.items() if c == cls]
            self.guards[key] = PoisoningAwareDriftGuard(
                cls,
                members,
                self.initial[k],
                self.anchor[k],
                self.canary.get(k, np.empty(0)),
                GuardConfig(target_fpr=self.target_fpr),
            )
        return self.guards[key]

    def observe(self, ip: str, k: int, score: float, first_ts_ns: int) -> dict[str, Any] | None:
        """Add one score. Returns a record when a window closes and drift handling had something to say."""
        if k not in self.anchor or k not in self.initial:
            return None
        cls = self.ip_to_class.get(ip, "global")
        event: dict[str, Any] = {"device_id": ip, "score": float(score)}
        previous = self.last_seen_ns.get(ip)
        if previous is not None and first_ts_ns > previous:
            event["iat_ms"] = (first_ts_ns - previous) / 1e6
        self.last_seen_ns[ip] = first_ts_ns
        buf = self.buffers.setdefault((cls, k), [])
        buf.append(event)
        if len(buf) < self.window:
            return None
        events, self.buffers[(cls, k)] = list(buf), []

        guard = self._guard(cls, k)
        before, baseline = guard.threshold, guard.baseline_mean
        res = guard.evaluate_window(events, mode="guarded" if self.mode == "guarded" else "plain_adwin_retrain")
        status = str(res["status"])
        # Without known attack scores G4 cannot test detection, so the guard must not raise the threshold.
        if self.mode == "guarded" and guard.threshold > before and not len(self.canary.get(k, ())):
            guard.threshold, guard.baseline_mean, guard.prev_threshold = before, baseline, None
            status = "REJECTED_NO_CANARY"
        if status == "NO_DRIFT":
            return None
        record = {
            "mode": self.mode,
            "device_class": cls,
            "checkpoint_n": k,
            "status": status,
            "old_threshold": round(float(before), 6),
            "new_threshold": round(float(guard.threshold), 6),
        }
        self.log.append(record)
        return record


def load_canary(path: str) -> dict[int, np.ndarray]:
    """Attack scores per checkpoint from scripts/build_canary.py (validation split, never test data)."""
    with open(path, encoding="utf-8") as f:
        return {int(k): np.asarray(v, dtype=np.float64) for k, v in json.load(f)["scores"].items()}


def load_anchor(model_dir: str, checkpoints: list[int]) -> dict[int, np.ndarray]:
    return {k: np.load(os.path.join(model_dir, f"calib_scores_k{k}.npy")) for k in checkpoints}
