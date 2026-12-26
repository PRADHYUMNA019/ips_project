"""Per-feature attribution for alerts. Kept free of PyTorch so the live engine does not import it."""

from typing import Any, Dict, List

import numpy as np


def explain_anomaly(sq_errors_row: np.ndarray, feature_names: List[str], top_k: int = 3) -> List[Dict[str, Any]]:
    """Return top-k contributing features for an alert explanation."""
    top_indices = np.argsort(sq_errors_row)[::-1][:top_k]
    explanations = []
    for idx in top_indices:
        explanations.append(
            {
                "feature": feature_names[idx] if idx < len(feature_names) else f"feat_{idx}",
                "squared_error": float(sq_errors_row[idx]),
            }
        )
    return explanations
