#!/usr/bin/env python3
"""tests/test_phase5_gaps_p10.py — Unit tests for Phase 5 engine hardening & drift guard (Prompt 10 §5.1–5.5)."""

from __future__ import annotations

import ctypes
import json
import numpy as np
import pytest

from ips.drift.guard import GuardConfig, PoisoningAwareDriftGuard
from ips.engine.engine import IPSEngine, MockBPFBackend, SchemaVersionMismatchError
from ips.engine.schema import SCHEMA_VERSION, VERDICT_DROP, load_system_config, make_ctypes_schemas, make_flow_key


def test_user_space_event_deduplication_and_flow_restart_p10_5():
    """§5.1: Defensive user-space deduplication skips duplicate (flow, first_ts_ns, checkpoint) events without blocking restarted flows."""
    cfg = load_system_config()
    cfg["system"]["early_n"] = 16
    cfg["system"]["checkpoints"] = [4, 8, 16]
    cfg["engine"]["dedup_cache_max"] = 64
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    engine = IPSEngine(config=cfg, backend=backend, mode_override="enforce", bypass_override=True)
    engine.threshold = 999.0
    engine.ckpt_thresholds = {4: 999.0, 8: 999.0, 16: 999.0}

    ev = {
        "schema_version": SCHEMA_VERSION,
        "ip_a": "10.0.1.11",
        "port_a": 50100,
        "ip_b": "10.0.2.10",
        "port_b": 443,
        "proto": "TCP",
        "initiator_ip": "10.0.1.11",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "first_ts_ns": 5_000_000_000,
        "last_ts_ns": 5_010_000_000,
        "sizes": [120, 80, 120, 80],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [3_000_000, 3_000_000, 4_000_000],
    }
    d1 = engine.handle_early_flow_event(ev, now_ns=5_015_000_000)
    assert d1["verdict_written"] == "CONTINUE"
    assert len(engine.decisions_log) == 1
    assert engine.dedup_skipped_count == 0

    # Duplicate delivery of the exact same (flow, first_ts_ns, checkpoint_idx=0) is skipped defensively
    d_dup = engine.handle_early_flow_event(ev, now_ns=5_016_000_000)
    assert d_dup["status"] == "DUPLICATE_EVENT_SKIPPED"
    assert d_dup["verdict_written"] == "DEDUP_SKIPPED"
    assert d_dup["is_duplicate"] is True
    assert engine.dedup_skipped_count == 1
    assert len(engine.decisions_log) == 1

    # Next checkpoint (k=8, checkpoint_idx=1) on the same flow is NOT skipped
    ev_k8 = dict(ev, valid_len=8, checkpoint_idx=1, sizes=[120, 80] * 4, dirs=[0, 1] * 4, iat_ns=[3_000_000] * 7)
    d_k8 = engine.handle_early_flow_event(ev_k8, now_ns=5_030_000_000)
    assert d_k8["verdict_written"] == "CONTINUE"
    assert len(engine.decisions_log) == 2

    # Restarted flow on the same 5-tuple with a new first_ts_ns is NOT skipped at checkpoint 0
    ev_restart = dict(ev, first_ts_ns=200_000_000_000, last_ts_ns=200_010_000_000)
    d_re = engine.handle_early_flow_event(ev_restart, now_ns=200_015_000_000)
    assert d_re["verdict_written"] == "CONTINUE"
    assert len(engine.decisions_log) == 3


def test_unknown_schema_version_refused_with_clear_error_p10_5():
    """§5.1: Unknown schema_version is refused with a clear SchemaVersionMismatchError."""
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    engine = IPSEngine(backend=backend, mode_override="enforce")

    bad_ev = {
        "schema_version": SCHEMA_VERSION + 99,
        "ip_a": "10.0.1.4",
        "port_a": 40000,
        "ip_b": "10.0.2.10",
        "port_b": 443,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "first_ts_ns": 1_000_000,
        "last_ts_ns": 2_000_000,
        "sizes": [100] * 4,
        "dirs": [0] * 4,
        "iat_ns": [1000] * 3,
    }
    with pytest.raises(SchemaVersionMismatchError, match="Refused event with unsupported schema_version"):
        engine.handle_early_flow_event(bad_ev, now_ns=3_000_000)
    assert engine.schema_mismatch_count == 1
    assert len(engine.decisions_log) == 0

    # Also test strict mode on raw ctypes ring-buffer parsing
    schemas = make_ctypes_schemas(16)
    raw_ev = schemas.EarlyFlowEvent()
    raw_ev.schema_version = 777
    raw_bytes = ctypes.string_at(ctypes.byref(raw_ev), ctypes.sizeof(raw_ev))
    buf = (ctypes.c_char * len(raw_bytes)).from_buffer_copy(raw_bytes)
    with pytest.raises(SchemaVersionMismatchError, match="Refused unknown schema_version=777"):
        engine.parse_ringbuf_event(buf, size=len(raw_bytes), strict=True)
    assert engine.schema_mismatch_count == 2


def test_simulated_engine_crash_fail_open_and_ttl_decay_p10_5():
    """§5.1: If user-space engine crashes/stops polling, XDP fast path fails open for new traffic and decays active verdicts at TTL."""
    cfg = load_system_config()
    cfg["system"]["early_n"] = 16
    cfg["system"]["checkpoints"] = [4, 8, 16]
    cfg["system"]["drop_ttl_s"] = 30
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    engine: IPSEngine | None = IPSEngine(config=cfg, backend=backend, mode_override="enforce", bypass_override=True)
    engine.threshold = 0.0001
    engine.ckpt_thresholds = {4: 0.0001, 8: 0.0001, 16: 0.0001}

    t0 = 1_000_000_000
    # 1. Pre-crash: attack flow gets DROP at k=4
    for p in range(4):
        act, ev = backend.simulate_packet("10.0.1.4", 51111, "10.0.2.10", 8443, "TCP", 1400, 0, t0 + p * 100_000)
        assert act == "XDP_PASS"
        if ev is not None and engine is not None:
            dec = engine.handle_early_flow_event(ev, now_ns=t0 + p * 100_000)
            assert dec["verdict_written"] == "DROP"

    # 2. Simulate user-space engine crash (stop polling & simulating ring buffer saturation on unconsumed events)
    engine = None
    backend.simulate_ringbuf_full = True

    # Existing verdict continues dropping offending flow during its 30s TTL
    act_mid, _ = backend.simulate_packet("10.0.1.4", 51111, "10.0.2.10", 8443, "TCP", 1400, 0, t0 + 5_000_000_000)
    assert act_mid == "XDP_DROP"

    # Brand-new flows fail open (XDP_PASS) even across 20 packets when ring buffer is full and user-space is dead
    for p in range(20):
        act_new, ev_new = backend.simulate_packet("10.0.1.12", 61000, "10.0.2.10", 443, "TCP", 200, p % 2, t0 + 6_000_000_000 + p * 100_000)
        assert act_new == "XDP_PASS"
        assert ev_new is None

    # After 31s (> 30s drop_ttl_s), old DROP verdict expires automatically without user-space intervention
    fk = make_flow_key("10.0.1.4", 51111, "10.0.2.10", 8443, "TCP")
    act_post_ttl, _ = backend.simulate_packet("10.0.1.4", 51111, "10.0.2.10", 8443, "TCP", 200, 0, t0 + 31_000_000_000)
    assert act_post_ttl == "XDP_PASS"
    assert backend.get_verdict(fk, t0 + 31_000_000_000) != VERDICT_DROP


def test_export_metrics_jsonl_and_guard_rollback_p10_5(tmp_path):
    """§5.1 & §5.2: Verify JSONL metrics export format and post-update guard rollback on alert spike."""
    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    engine = IPSEngine(backend=backend, mode_override="enforce")
    engine.threshold = 0.001
    engine.ckpt_thresholds = {4: 0.001, 8: 0.001, 16: 0.001}

    ev = {
        "schema_version": SCHEMA_VERSION,
        "ip_a": "10.0.1.4",
        "port_a": 42000,
        "ip_b": "10.0.2.10",
        "port_b": 443,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "first_ts_ns": 100_000,
        "last_ts_ns": 200_000,
        "sizes": [1400] * 4,
        "dirs": [0] * 4,
        "iat_ns": [10_000] * 3,
    }
    engine.handle_early_flow_event(ev, now_ns=250_000)
    engine.handle_early_flow_event(ev, now_ns=260_000)  # duplicate

    out_f = tmp_path / "metrics.jsonl"
    rec = engine.export_metrics_jsonl(str(out_f), extra={"run_tag": "unit_test"})
    assert rec["decisions_count"] == 1
    assert rec["anomalies_detected"] == 1
    assert rec["dedup_skipped_count"] == 1
    assert rec["verdict_counts"] == {"DROP": 1}
    lines = out_f.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    parsed = json.loads(lines[0])
    assert parsed["extra"]["run_tag"] == "unit_test"

    # Also verify PoisoningAwareDriftGuard post-update rollback restores exact previous threshold
    rng = np.random.default_rng(42)
    anchor = rng.uniform(0.005, 0.02, size=300)
    canary = rng.uniform(0.15, 0.30, size=100)
    guard = PoisoningAwareDriftGuard(
        device_class="sensor",
        class_devices=["d1", "d2", "d3"],
        initial_threshold=0.05,
        anchor_benign_scores=anchor,
        canary_dev_attack_scores=canary,
        config=GuardConfig(target_fpr=0.01, rollback_alert_rate_max=0.20),
    )
    for _w in range(2):
        win = [
            {"device_id": d, "score": float(0.032 + rng.normal(0.0, 0.002)), "iat_ms": float(rng.gamma(3.0, 2000.0)), "is_attack": False}
            for d in ("d1", "d2", "d3")
            for _ in range(30)
        ]
        res = guard.evaluate_window(win, mode="guarded")
    assert res["adapted"] is True
    updated_tau = guard.threshold
    assert updated_tau != pytest.approx(0.05)

    # Trigger post-update alert spike (>20% above updated_tau) -> must roll back to 0.05
    spike_scores = np.full(100, updated_tau + 0.05)
    rb = guard.check_post_update_health(spike_scores)
    assert rb["rolled_back"] is True
    assert guard.threshold == pytest.approx(0.05)
