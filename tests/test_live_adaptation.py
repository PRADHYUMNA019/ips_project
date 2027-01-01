"""Live threshold adaptation (UNIT TEST: made-up scores, no kernel)."""

import sys
from pathlib import Path

import numpy as np

from ips.drift.live import LiveDriftAdapter
from ips.engine.engine import IPSEngine, MockBPFBackend, apply_default_model_dir
from ips.engine.schema import load_system_config

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

FLEET = {f"10.0.1.{i}": "plug" for i in range(1, 5)}
ANCHOR = {8: np.random.default_rng(0).uniform(0.0, 0.01, 500)}
CANARY = {8: np.full(50, 0.06)}


def feed(adapter, ips, score, windows):
    ts = 1_000_000_000
    for i in range(windows * adapter.window):
        ts += 7_000_000 + (i * i % 13) * 40_000_000  # irregular gaps, so G3 does not call it periodic
        adapter.observe(ips[i % len(ips)], 8, score, ts)
    return adapter


def make(mode, canary=CANARY):
    return LiveDriftAdapter(mode, {8: 0.044}, ANCHOR, dict(FLEET), canary)


def test_unguarded_threshold_is_poisoned_by_one_host():
    a = feed(make("unguarded"), ["10.0.1.1"], 0.06, 2)
    assert a.threshold("10.0.1.1", 8) > 0.06


def test_guard_rejects_one_host():
    a = feed(make("guarded"), ["10.0.1.1"], 0.06, 4)
    assert a.threshold("10.0.1.1", 8) == 0.044
    assert any(r["status"].startswith("REJECTED_G2") for r in a.log)


def test_guard_rejects_unregistered_source():
    a = feed(make("guarded"), ["192.168.9.9"], 0.06, 4)
    assert a.threshold("192.168.9.9", 8) == 0.044


def test_guard_blocks_fleet_wide_rise_that_would_hide_known_attacks():
    a = feed(make("guarded"), list(FLEET), 0.06, 4)
    assert a.threshold("10.0.1.1", 8) == 0.044
    assert any(r["status"] == "REJECTED_G4_CANARY_TPR_DROP" for r in a.log)


def test_guard_without_canary_never_raises():
    a = feed(make("guarded", canary=None), list(FLEET), 0.06, 4)
    assert a.threshold("10.0.1.1", 8) == 0.044
    assert any(r["status"] == "REJECTED_NO_CANARY" for r in a.log)


def test_engine_adaptation_is_off_by_default_and_loads_when_asked():
    cfg = load_system_config()
    apply_default_model_dir(cfg)
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    assert IPSEngine(config=cfg, backend=backend).adapter is None
    cfg["engine"]["adaptation"] = {"mode": "guarded"}
    engine = IPSEngine(config=cfg, backend=backend)
    assert engine.adapter is not None and engine.adapter.mode == "guarded"


def test_poisoning_demo_plan_keeps_phases_apart():
    from demo_poisoning import plan

    profiles = [{"idx": i, "is_attack": i % 2, "sizes": [50] * 10, "dirs": [0, 1] * 5, "gaps_ms": [float(i)] * 9} for i in range(20)]
    flows, ranges = plan(profiles, probes=3, poison=10)
    assert [f["idx"] for f in flows] == list(range(16))
    assert ranges == [(0, 3), (3, 13), (13, 16)]
    assert all(f["is_attack"] for f in flows)
    assert [f["gaps_ms"] for f in flows[:3]] == [f["gaps_ms"] for f in flows[13:]]


def test_site_calibration_replaces_only_thresholds_with_enough_samples():
    from calibrate_site import recalibrate

    info = {"tau_equal_1e2": 0.04, "tau_equal_1e3": 0.08}
    manifest = {"checkpoints": [4, 8, 16], "checkpoint_models": {str(k): dict(info) for k in (4, 8, 16)}}
    scores = {4: list(np.linspace(0, 1, 400)), 8: list(np.linspace(0, 1, 50))}
    done = recalibrate(manifest, scores)
    models = manifest["checkpoint_models"]
    assert models["4"]["tau_equal_1e2"] > 0.99 and models["4"]["tau_equal_1e3"] == 0.08
    assert models["8"] == info and models["16"] == info
    assert len(done) == 1


def test_engine_uses_the_adapted_threshold_for_the_next_flow():
    cfg = load_system_config()
    apply_default_model_dir(cfg)
    cfg["engine"]["adaptation"] = {"mode": "unguarded", "window": 4}
    engine = IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]), mode_override="observe")

    def event(i):
        return {
            "ip_a": "10.0.1.4", "port_a": 40000 + i, "ip_b": "10.0.2.10", "port_b": 9443, "initiator_ip": "10.0.1.4",
            "sizes": [700] * 8, "dirs": [0, 1] * 4, "iat_ns": [1_000_000] * 7, "valid_len": 8, "checkpoint_idx": 1,
            "first_ts_ns": 1_000_000_000 * (i + 1), "last_ts_ns": 1_000_000_000 * (i + 1) + 7_000_000,
        }  # fmt: skip

    first = engine.handle_early_flow_event(event(0))
    assert first["is_anomaly"], "the made-up flow must start above the threshold for this test to mean anything"
    for i in range(1, 4):
        engine.handle_early_flow_event(event(i))
    after = engine.handle_early_flow_event(event(4))
    assert after["threshold"] > first["threshold"] and not after["is_anomaly"]


def test_every_closed_window_is_counted_with_its_reason():
    a = feed(make("guarded"), ["10.0.1.1"], 0.06, 4)
    assert sum(a.status_counts.values()) == 4
    assert any("REJECTED_G2" in key for key in a.status_counts)
