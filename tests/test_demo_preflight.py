"""The demo preflight reports problems instead of starting (UNIT TEST, no testbed)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from demo_live import preflight  # noqa: E402


def test_missing_inputs_are_reported(tmp_path):
    checks = {name: passed for name, passed, _ in preflight(str(tmp_path / "none.json"), str(tmp_path), 6)}
    assert checks["replay profiles"] is False and checks["model files"] is False


def test_frozen_models_are_found(tmp_path):
    checks = {name: passed for name, passed, _ in preflight(str(tmp_path / "none.json"), None, 6)}
    assert checks["model files"] is True
