"""Enforce mode is allowed only for models that passed, and a bad update is undone."""

import json
import subprocess
import sys
from pathlib import Path

import numpy as np

from ips.drift.live import LiveDriftAdapter
from ips.engine.qualification import check, judge, model_fingerprint

REPO = Path(__file__).resolve().parents[1]
GOOD = {"benign_test": {"rate": 0.01, "total": 900}, "attack_a": {"rate": 0.9, "total": 50}}


def models(tmp_path):
    (tmp_path / "manifest.json").write_text('{"t": 1}')
    (tmp_path / "ae_int8.onnx").write_bytes(b"model")
    return tmp_path


def test_judge_gives_reasons():
    assert judge(GOOD) == (True, [])
    assert not judge({**GOOD, "benign_test": {"rate": 0.2, "total": 900}})[0]
    assert not judge({**GOOD, "attack_a": {"rate": 0.0, "total": 50}})[0]
    assert not judge({**GOOD, "benign_test": {"rate": 0.0, "total": 10}})[0]
    assert not judge({"benign_test": GOOD["benign_test"]})[0]


def test_file_is_bound_to_the_models(tmp_path):
    directory = models(tmp_path)
    path = tmp_path / "q.json"
    path.write_text(json.dumps({"model_fingerprint": model_fingerprint(directory), "results": GOOD}))
    assert check(path, directory) == (True, "qualified")
    (directory / "manifest.json").write_text('{"t": 2}')  # a changed threshold
    assert not check(path, directory)[0]
    assert not check(tmp_path / "missing.json", directory)[0]


def test_engine_falls_back_to_observe_when_not_qualified(tmp_path):
    cmd = [sys.executable, "-m", "ips.engine", "--dry-run", "--mode", "enforce", "--model-dir", str(REPO / "artifacts" / "models_v1")]
    bad = subprocess.run([*cmd, "--qualification", str(tmp_path / "none.json")], cwd=REPO, capture_output=True, text=True, check=True)
    assert json.loads(bad.stdout.strip().splitlines()[-1])["mode"] == "observe"
    good = tmp_path / "q.json"
    good.write_text(json.dumps({"model_fingerprint": model_fingerprint(REPO / "artifacts" / "models_v1"), "results": GOOD}))
    ok = subprocess.run([*cmd, "--qualification", str(good)], cwd=REPO, capture_output=True, text=True, check=True)
    assert json.loads(ok.stdout.strip().splitlines()[-1])["mode"] == "enforce"


def test_update_that_does_not_settle_is_rolled_back():
    fleet = {f"10.0.1.{i}": "plug" for i in range(1, 5)}
    adapter = LiveDriftAdapter("guarded", {8: 0.044}, {8: np.linspace(0.0, 0.01, 200)}, fleet, {8: np.full(20, 0.5)})
    guard = adapter._guard("plug", 8)
    guard.prev_threshold, guard.threshold = 0.044, 0.05
    adapter.pending_check[("plug", 8)] = 0.005
    record = None
    for i in range(adapter.window):
        record = adapter.observe("10.0.1.1", 8, 0.2, 1_000_000_000 + i * 50_000_000)
    assert record["status"] == "ROLLED_BACK" and adapter.threshold("10.0.1.1", 8) == 0.044
    assert guard.baseline_mean == 0.005 and not adapter.pending_check
