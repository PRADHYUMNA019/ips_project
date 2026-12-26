"""UNIT TEST: delayed checkpoints, watchdog recovery and bounded history (mock backend, not results)."""

from ips.engine.engine import IPSEngine, MockBPFBackend
from ips.engine.schema import load_system_config
from ips.eval.live_detection import checkpoint_coverage, latency_stats


def _engine(history: int = 10000) -> IPSEngine:
    cfg = load_system_config()
    cfg.setdefault("engine", {})["decisions_history_max"] = history
    return IPSEngine(config=cfg, backend=MockBPFBackend(early_n=16, checkpoints=[4, 8, 16]))


def _event(n: int, idx: int, port: int = 1000) -> dict:
    return {
        "ip_a": "10.0.1.4",
        "port_a": port,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100] * n,
        "dirs": [0] * n,
        "iat_ns": [1_000_000] * (n - 1),
        "valid_len": n,
        "checkpoint_idx": idx,
        "first_ts_ns": 1,
        "last_ts_ns": 2,
    }


def test_delayed_checkpoint_uses_its_own_model():
    eng = _engine()
    for port, (n, idx, k) in enumerate([(5, 0, 4), (8, 0, 4), (9, 1, 8), (16, 2, 16)]):
        decision = eng.handle_early_flow_event(_event(n, idx, port), now_ns=10)
        assert decision["checkpoint_n"] == k
        assert decision["payload_packets_at_verdict"] == n
        assert decision["is_final_checkpoint"] is (k == 16)


def test_watchdog_recovers_after_one_lag_spike():
    eng = _engine()
    eng.last_lag_ms = eng.max_engine_lag_ms + 1
    assert eng.step_watchdog(1.0)["shed_active"]
    assert not eng.step_watchdog(2.0 + eng.cooldown_s)["shed_active"]


def test_history_is_bounded_and_totals_are_kept(tmp_path):
    eng = _engine(history=3)
    for port in range(5):
        eng.handle_early_flow_event(_event(4, 0, port), now_ns=10)
    record = eng.export_metrics_jsonl(str(tmp_path / "m.jsonl"))
    assert len(eng.decisions_log) == 3
    assert record["decisions_count"] == 5


def test_coverage_and_latency_diagnostics():
    profiles = [{"idx": i, "sizes": [100] * 16} for i in range(3)]

    def dec(idx, k, written, ms):
        return {"initiator_ip": "10.0.1.4", "initiator_port": 100 + idx, "checkpoint_n": k,
                "score": 0.0, "verdict_written": written, "kernel_to_verdict_ms": ms}  # fmt: skip

    decisions = [dec(0, 4, "DROP", 1.0), dec(1, 4, "CONTINUE", 3.0), dec(1, 8, "CONTINUE", None)]
    cov = checkpoint_coverage(profiles, decisions, 100, [4, 8])
    assert (cov["4"]["scored"], cov["4"]["eligible"]) == (2, 3)
    assert (cov["8"]["scored"], cov["8"]["eligible"]) == (1, 2)  # flow 0 was dropped at K4
    rows = {(r["checkpoint"], r["action"]): r for r in latency_stats(decisions)}
    assert rows[(4, "map_write")]["max"] == 1.0
    assert rows[(8, "no_write")]["n"] == 0 and rows[(8, "no_write")]["missing"] == 1
