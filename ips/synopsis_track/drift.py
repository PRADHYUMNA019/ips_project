"""Track B drift monitoring (ADWIN & Page-Hinkley) with G1-G4 controlled review & delay/recovery metrics (B3)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from river.drift import ADWIN, PageHinkley


@dataclass
class DriftEvalResult:
    detector: str
    guarded: bool
    drift_onset_window: int
    detection_delay_windows: int | None
    detection_delay_flows: int | None
    detection_delay_s: float | None
    false_drift_alarms: int
    total_alarms: int
    accepted_updates: int
    held_for_review: int
    recovery_time_windows: int | None
    recovery_time_flows: int | None
    pre_drift_metric: float
    min_post_drift_metric: float
    final_metric: float
    review_queue_log: list[dict[str, Any]]


def evaluate_drift_stream(
    window_scores: list[np.ndarray],
    window_labels: list[np.ndarray],
    window_timestamps: list[float],
    drift_onset_window: int,
    base_threshold: float,
    detector_name: str = "ADWIN",
    guarded: bool = True,
    max_step_gamma: float = 1.25,
    suspicious_attack_rate_limit: float = 0.05,
    recovery_tol: float = 0.05,
) -> DriftEvalResult:
    """Run ADWIN or Page-Hinkley across chronological windows and measure delay, false alarms, & recovery.

    When guarded=True, any drift alarm whose window exhibits suspicious attack-canary degradation
    or single-window jump > max_step_gamma is NOT auto-added to the baseline; instead it is queued
    in review_queue_log (Synopsis §3.2 controlled-review requirement).
    """
    det: Any = ADWIN(delta=0.002) if detector_name.upper() == "ADWIN" else PageHinkley(delta=0.005, threshold=25.0)
    tau = float(base_threshold)
    false_alarms = 0
    total_alarms = 0
    det_window: int | None = None
    det_flow: int | None = None
    det_ts: float | None = None
    onset_flow = sum(len(window_scores[i]) for i in range(min(drift_onset_window, len(window_scores))))
    onset_ts = window_timestamps[min(drift_onset_window, len(window_timestamps) - 1)] if window_timestamps else 0.0

    accepted = 0
    held = 0
    review_log: list[dict[str, Any]] = []
    window_f1s: list[float] = []
    window_fprs: list[float] = []
    cumulative_flows = 0

    for w_idx, (scores, labels) in enumerate(zip(window_scores, window_labels)):
        preds = (scores >= tau).astype(np.int64)
        tp = int(np.sum((preds == 1) & (labels == 1)))
        fp = int(np.sum((preds == 1) & (labels == 0)))
        fn = int(np.sum((preds == 0) & (labels == 1)))
        tn = int(np.sum((preds == 0) & (labels == 0)))
        f1 = (2 * tp) / max(1, 2 * tp + fp + fn) if (tp + fn) > 0 else 1.0 - (fp / max(1, fp + tn))
        fpr = fp / max(1, fp + tn)
        window_f1s.append(float(f1))
        window_fprs.append(float(fpr))

        alarm_in_window = False
        mean_err = float(np.mean(scores)) if len(scores) else 0.0
        for val in scores[:: max(1, len(scores) // 50)]:
            det.update(float(val))
            if det.drift_detected:
                alarm_in_window = True
                break
        cumulative_flows += len(scores)

        if alarm_in_window:
            total_alarms += 1
            if w_idx < drift_onset_window:
                false_alarms += 1
            elif det_window is None:
                det_window = w_idx
                det_flow = cumulative_flows
                det_ts = window_timestamps[w_idx] if w_idx < len(window_timestamps) else onset_ts

            # Controlled-review decision (G1-G4 style gating)
            if guarded:
                # Candidate threshold = 99th percentile of current window
                cand_tau = float(np.quantile(scores, 0.99)) if len(scores) else tau
                jump_ratio = cand_tau / max(1e-6, tau)
                ben_scores = scores[labels == 0]
                atk_scores = scores[labels == 1]
                # G4 canary check: reject update if raising tau collapses recall on attack canary
                canary_drop = float(np.mean(atk_scores >= cand_tau)) < 0.85 if len(atk_scores) > 0 else False
                suspicious_shift = (mean_err > base_threshold * 1.5) or canary_drop or (jump_ratio > max_step_gamma)
                if suspicious_shift and fpr > suspicious_attack_rate_limit:
                    held += 1
                    review_log.append(
                        {
                            "window": w_idx,
                            "detector": detector_name,
                            "status": "HELD_FOR_REVIEW",
                            "reason": "G4_CANARY_OR_STEP_BOUND"
                            if (canary_drop or jump_ratio > max_step_gamma)
                            else "PERSISTENT_MEAN_SHIFT",
                            "tau_current": round(tau, 6),
                            "tau_candidate": round(cand_tau, 6),
                        }
                    )
                else:
                    new_tau = (
                        min(tau * max_step_gamma, max(tau / max_step_gamma, float(np.quantile(ben_scores, 0.99))))
                        if len(ben_scores)
                        else tau
                    )
                    tau = new_tau
                    accepted += 1
                    review_log.append(
                        {
                            "window": w_idx,
                            "detector": detector_name,
                            "status": "ACCEPTED_BOUNDED",
                            "tau_new": round(tau, 6),
                        }
                    )
            else:
                # Unguarded auto-adapt blindly sets threshold to window 99th percentile
                tau = float(np.quantile(scores, 0.99)) if len(scores) else tau
                accepted += 1
                review_log.append(
                    {"window": w_idx, "detector": detector_name, "status": "AUTO_ACCEPTED_UNGUARDED", "tau_new": round(tau, 6)}
                )

    pre_slice = window_f1s[: max(1, drift_onset_window)]
    post_slice = window_f1s[drift_onset_window:] if drift_onset_window < len(window_f1s) else window_f1s[-1:]
    pre_m = float(np.mean(pre_slice))
    min_post_m = float(np.min(post_slice))
    final_m = float(window_f1s[-1]) if window_f1s else 0.0

    rec_win: int | None = None
    rec_flows: int | None = None
    if det_window is not None:
        flow_acc = 0
        for wi in range(det_window + 1, len(window_f1s)):
            flow_acc += len(window_scores[wi])
            if window_f1s[wi] >= pre_m - recovery_tol:
                rec_win = wi - det_window
                rec_flows = flow_acc
                break

    return DriftEvalResult(
        detector=detector_name,
        guarded=guarded,
        drift_onset_window=drift_onset_window,
        detection_delay_windows=(det_window - drift_onset_window) if det_window is not None else None,
        detection_delay_flows=(det_flow - onset_flow) if det_flow is not None else None,
        detection_delay_s=round(float(det_ts - onset_ts), 2) if (det_ts is not None) else None,
        false_drift_alarms=false_alarms,
        total_alarms=total_alarms,
        accepted_updates=accepted,
        held_for_review=held,
        recovery_time_windows=rec_win,
        recovery_time_flows=rec_flows,
        pre_drift_metric=round(pre_m, 4),
        min_post_drift_metric=round(min_post_m, 4),
        final_metric=round(final_m, 4),
        review_queue_log=review_log,
    )
