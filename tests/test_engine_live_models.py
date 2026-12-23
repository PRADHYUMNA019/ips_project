"""UNIT TEST — the live engine must score with the frozen ONNX models and keep Tier-2 alert-only."""

import json
import os
import subprocess
import sys

import pytest

import ips.engine.engine as engine_mod
from ips.engine.engine import REPO_DIR, IPSEngine, MockBPFBackend, apply_default_model_dir
from ips.engine.schema import VERDICT_NONE, load_system_config, make_flow_key

MODEL_DIR = os.path.join(REPO_DIR, "artifacts", "models_v1")


def _manifest():
    with open(os.path.join(MODEL_DIR, "manifest.json"), encoding="utf-8") as f:
        return json.load(f)["checkpoint_models"]


def _engine(mode="enforce", **engine_overrides):
    cfg = load_system_config()
    cfg["engine"].update(engine_overrides)
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    return IPSEngine(config=cfg, backend=backend, mode_override=mode)


def _event(sport, first_ts_ns, ckpt=4):
    return {
        "ip_a": "10.0.1.4",
        "port_a": sport,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "initiator_ip": "10.0.1.4",
        "initiator_port": sport,
        "first_ts_ns": first_ts_ns,
        "last_ts_ns": first_ts_ns + 3_000_000,
        "sizes": [200, 1200, 64, 40][:ckpt],
        "dirs": [0, 1, 0, 0][:ckpt],
        "iat_ns": [1_000_000] * (ckpt - 1),
        "valid_len": ckpt,
        "checkpoint_idx": 0,
    }


def test_default_model_dir_is_frozen_artifacts_when_no_model_card(monkeypatch):
    monkeypatch.setattr(os.path, "exists", lambda _p: False)
    cfg = {"system": {}, "engine": {}}
    apply_default_model_dir(cfg)
    assert cfg["engine"]["model_dir"] == os.path.join("artifacts", "models_v1")


def test_explicit_model_dir_wins():
    cfg = {"system": {}, "engine": {"model_card": "x.json"}}
    apply_default_model_dir(cfg, MODEL_DIR)
    assert cfg["engine"]["model_dir"] == MODEL_DIR


def test_manifest_models_and_thresholds_are_used():
    pytest.importorskip("onnxruntime")
    eng = _engine(model_dir=MODEL_DIR)
    assert eng.models_complete()
    assert eng.model_source == "manifest"
    for k, info in _manifest().items():
        assert eng.ckpt_thresholds[int(k)] == pytest.approx(info["tau_equal_1e3"])
    dec = eng.handle_early_flow_event(_event(40000, 1_000_000_000), now_ns=2_000_000_000)
    assert dec["scorer"] == "onnx"
    assert dec["threshold"] == pytest.approx(_manifest()["4"]["tau_equal_1e3"], abs=1e-6)


def test_missing_model_dir_is_reported_not_silently_complete(tmp_path):
    eng = _engine(model_dir=str(tmp_path))
    assert not eng.models_complete()
    assert eng.load_warnings


def test_tier2_alerts_once_per_periodic_pair_and_never_writes_verdicts():
    eng = _engine(mode="observe")
    for i in range(12):
        eng.handle_early_flow_event(_event(41000 + i, (i + 1) * 10_000_000_000), now_ns=(i + 1) * 10_000_000_000 + 4_000_000)
    assert len(eng.tier2_log) == 1
    alert = eng.tier2_log[0]
    assert alert["dst_port"] == 8883
    assert alert["connections_observed"] == 8
    assert eng.backend.verdict_map == {}
    assert eng.backend.get_verdict(make_flow_key("10.0.1.4", 41000, "10.0.2.10", 8883, "TCP"), 0) == VERDICT_NONE


def test_tier2_counts_a_flow_once_across_checkpoints():
    eng = _engine(mode="observe")
    for ckpt in (4, 4):
        eng.handle_early_flow_event(_event(42000, 5_000_000_000, ckpt), now_ns=6_000_000_000)
    assert len(eng.tier2_tracker.conn_times[("10.0.1.4", "10.0.2.10", 8883)]) == 1


def test_tier2_off_and_pair_limit():
    off = _engine(mode="observe", tier2={"mode": "off"})
    off.handle_early_flow_event(_event(43000, 1_000_000_000), now_ns=2_000_000_000)
    assert off.tier2_tracker.conn_times == {}

    small = _engine(mode="observe", tier2={"mode": "alert", "max_pairs": 2})
    for i in range(5):
        ev = _event(44000 + i, (i + 1) * 1_000_000_000)
        ev["port_b"] = 9000 + i
        small.handle_early_flow_event(ev, now_ns=(i + 2) * 1_000_000_000)
    assert len(small.tier2_tracker.conn_times) <= 2


def test_live_cli_refuses_to_run_without_models(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_mod, "BCCKernelBackend", lambda cfg: MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]))
    telemetry = tmp_path / "t.jsonl"
    monkeypatch.setattr(sys, "argv", ["ips.engine", "--model-dir", str(tmp_path), "--telemetry-out", str(telemetry)])
    with pytest.raises(SystemExit) as exc:
        engine_mod.run_cli()
    assert exc.value.code == 2
    assert not telemetry.exists()


def test_dry_run_reports_all_three_checkpoint_models():
    pytest.importorskip("onnxruntime")
    dry = subprocess.run([sys.executable, "-m", "ips.engine", "--dry-run"], cwd=REPO_DIR, capture_output=True, text=True, timeout=60)
    assert dry.returncode == 0
    assert json.loads(dry.stdout.strip().splitlines()[-1])["ckpt_sessions_loaded"] == [4, 8, 16]
