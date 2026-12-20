"""Calibrated risk fusion combining known-attack classifier and anomaly detector (Prompt 13 B2)."""

from __future__ import annotations

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import balanced_accuracy_score, f1_score


class RiskFusion:
    """Combines p_sup in [0, 1] and p_anom in [0, 1] into a calibrated risk score in [0, 1].

    All parameters are fitted strictly on validation data (never test).
    """

    def __init__(self, mode: str = "noisy_or", w_sup: float = 0.65, w_anom: float = 0.35) -> None:
        if mode not in {"max", "noisy_or", "weighted", "logistic"}:
            raise ValueError(f"Unsupported fusion mode: {mode!r}")
        self.mode = mode
        self.w_sup = float(w_sup)
        self.w_anom = float(w_anom)
        self._lr: LogisticRegression | None = None

    def fit(self, p_sup_val: np.ndarray, p_anom_val: np.ndarray, y_val: np.ndarray) -> dict[str, float]:
        """Fit logistic stack or validate weights strictly on validation split."""
        s = np.clip(np.asarray(p_sup_val, dtype=np.float64), 0.0, 1.0)
        a = np.clip(np.asarray(p_anom_val, dtype=np.float64), 0.0, 1.0)
        y = np.asarray(y_val, dtype=np.int64)
        if self.mode == "logistic":
            feats = np.column_stack([s, a])
            lr = LogisticRegression(C=1.0, class_weight="balanced", max_iter=500, random_state=42)
            lr.fit(feats, y)
            self._lr = lr
        fused = self.fuse(s, a)
        preds = (fused >= 0.5).astype(np.int64)
        return {
            "val_balanced_acc": float(balanced_accuracy_score(y, preds)) if len(np.unique(y)) > 1 else 0.0,
            "val_f1": float(f1_score(y, preds, zero_division=0)),
        }

    def fuse(self, p_sup: np.ndarray, p_anom: np.ndarray) -> np.ndarray:
        s = np.clip(np.asarray(p_sup, dtype=np.float64), 0.0, 1.0)
        a = np.clip(np.asarray(p_anom, dtype=np.float64), 0.0, 1.0)
        if self.mode == "max":
            return np.maximum(s, a)
        if self.mode == "noisy_or":
            return 1.0 - (1.0 - s) * (1.0 - a)
        if self.mode == "weighted":
            denom = max(1e-9, self.w_sup + self.w_anom)
            return np.clip((self.w_sup * s + self.w_anom * a) / denom, 0.0, 1.0)
        if self._lr is None:
            raise RuntimeError("Logistic RiskFusion must be fitted on validation data before calling fuse()")
        return self._lr.predict_proba(np.column_stack([s, a]))[:, 1].astype(np.float64)


def select_best_fusion(
    p_sup_val: np.ndarray,
    p_anom_val: np.ndarray,
    y_val: np.ndarray,
) -> tuple[RiskFusion, dict[str, dict[str, float]]]:
    """Select the fusion rule strictly on validation balanced accuracy (tie-break: F1)."""
    candidates = [
        RiskFusion("max"),
        RiskFusion("noisy_or"),
        RiskFusion("weighted", w_sup=0.65, w_anom=0.35),
        RiskFusion("logistic"),
    ]
    report: dict[str, dict[str, float]] = {}
    best_obj: RiskFusion | None = None
    best_key = (-1.0, -1.0)
    for cand in candidates:
        metrics = cand.fit(p_sup_val, p_anom_val, y_val)
        report[cand.mode] = metrics
        key = (metrics["val_balanced_acc"], metrics["val_f1"])
        if key > best_key:
            best_key = key
            best_obj = cand
    assert best_obj is not None
    return best_obj, report
