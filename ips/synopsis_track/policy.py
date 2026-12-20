"""ALLOW / THROTTLE / BLOCK policy engine with hysteresis, min-evidence, token bucket, and JSONL audit log (B2)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

ACTION_ALLOW = "ALLOW"
ACTION_THROTTLE = "THROTTLE"
ACTION_BLOCK = "BLOCK"


@dataclass
class HostTokenBucket:
    """Simulated per-host rate limiter backing the THROTTLE policy action."""

    rate_per_s: float = 2.0
    burst: float = 4.0
    tokens: float = 4.0
    last_ts: float = 0.0

    def allow_flow(self, now_s: float) -> bool:
        if self.last_ts <= 0.0:
            self.last_ts = now_s
        dt = max(0.0, now_s - self.last_ts)
        self.last_ts = now_s
        self.tokens = min(self.burst, self.tokens + dt * self.rate_per_s)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


@dataclass
class PolicyConfig:
    tau_throttle: float = 0.35
    tau_block: float = 0.70
    exit_delta: float = 0.05
    min_evidence_block: int = 1
    throttle_rate_per_s: float = 2.0
    throttle_burst: float = 4.0


@dataclass
class _HostState:
    state: str = ACTION_ALLOW
    high_risk_streak: int = 0
    bucket: HostTokenBucket = field(default_factory=HostTokenBucket)


class PolicyEngine:
    """Deterministic ALLOW / THROTTLE / BLOCK decision engine with hysteresis and JSONL decision log."""

    def __init__(self, cfg: PolicyConfig | None = None, log_path: Path | None = None) -> None:
        self.cfg = cfg or PolicyConfig()
        if self.cfg.tau_throttle >= self.cfg.tau_block:
            raise ValueError(f"Require tau_throttle < tau_block, got {self.cfg.tau_throttle} >= {self.cfg.tau_block}")
        self.log_path = log_path
        self._log_fh = None
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_fh = self.log_path.open("w", encoding="utf-8", newline="\n")
        self._hosts: dict[str, _HostState] = {}
        self.counts: dict[str, int] = {ACTION_ALLOW: 0, ACTION_THROTTLE: 0, ACTION_BLOCK: 0}
        self.throttled_dropped: int = 0

    def close(self) -> None:
        if self._log_fh is not None:
            self._log_fh.close()
            self._log_fh = None

    def _get_host(self, host_id: str) -> _HostState:
        st = self._hosts.get(host_id)
        if st is None:
            st = _HostState(
                bucket=HostTokenBucket(
                    rate_per_s=self.cfg.throttle_rate_per_s,
                    burst=self.cfg.throttle_burst,
                    tokens=self.cfg.throttle_burst,
                )
            )
            self._hosts[host_id] = st
        return st

    def decide(
        self,
        risk: float,
        host_id: str,
        ts_s: float,
        flow_idx: int = 0,
        p_sup: float = 0.0,
        p_anom: float = 0.0,
        y_true: int | None = None,
    ) -> dict[str, Any]:
        st = self._get_host(host_id)
        r = float(np.clip(risk, 0.0, 1.0))

        # Threshold comparison + hysteresis + min-evidence rule (target for M33 mutant)
        if r >= self.cfg.tau_block:
            st.high_risk_streak += 1
            if st.high_risk_streak >= self.cfg.min_evidence_block:
                action = ACTION_BLOCK
            else:
                action = ACTION_THROTTLE
        elif st.state == ACTION_BLOCK and r >= self.cfg.tau_block - self.cfg.exit_delta:
            action = ACTION_BLOCK
        elif r >= self.cfg.tau_throttle:
            st.high_risk_streak = 0
            action = ACTION_THROTTLE
        elif st.state == ACTION_THROTTLE and r >= self.cfg.tau_throttle - self.cfg.exit_delta:
            st.high_risk_streak = 0
            action = ACTION_THROTTLE
        else:
            st.high_risk_streak = 0
            action = ACTION_ALLOW

        st.state = action
        rate_limited_drop = False
        if action == ACTION_THROTTLE:
            if not st.bucket.allow_flow(ts_s):
                rate_limited_drop = True
                self.throttled_dropped += 1

        self.counts[action] += 1
        rec: dict[str, Any] = {
            "flow_idx": int(flow_idx),
            "ts_s": float(ts_s),
            "host_id": host_id,
            "p_sup": round(float(p_sup), 6),
            "p_anom": round(float(p_anom), 6),
            "risk": round(r, 6),
            "action": action,
            "rate_limited_drop": rate_limited_drop,
        }
        if y_true is not None:
            rec["y_true"] = int(y_true)
        if self._log_fh is not None:
            self._log_fh.write(json.dumps(rec) + "\n")
        return rec


def choose_policy_thresholds_on_val(
    risk_val: np.ndarray,
    y_val: np.ndarray,
    throttle_fpr_target: float = 0.02,
    block_fpr_target: float = 0.005,
) -> PolicyConfig:
    """Select tau_throttle and tau_block strictly on validation benign risk scores."""
    ben = np.asarray(risk_val, dtype=np.float64)[np.asarray(y_val) == 0]
    if len(ben) == 0:
        return PolicyConfig()
    tau_t = float(np.quantile(ben, max(0.0, 1.0 - throttle_fpr_target)))
    tau_b = float(np.quantile(ben, max(0.0, 1.0 - block_fpr_target)))
    if tau_b <= tau_t:
        tau_b = min(0.999, tau_t + 0.05)
        tau_t = max(0.001, tau_b - 0.05)
    return PolicyConfig(tau_throttle=tau_t, tau_block=tau_b, exit_delta=0.05, min_evidence_block=1)
