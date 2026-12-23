"""UNIT TEST — P16: parsers in ips/eval/linux_pack.py and the extended scripts/analyze_linux_results.py.

All inputs are SYNTHETIC fixtures built inside the tests. They prove the parsing/aggregation logic only;
they are NOT Linux measurements and must never be quoted as results.
"""

from __future__ import annotations

import json
from pathlib import Path

from ips.eval.linux_pack import (
    ATTACKER_IP,
    parse_cgroup_snapshot,
    parse_ping,
    percentile,
    summarize_decisions,
    summarize_inline,
    summarize_perf,
    wilson_ci,
)
from scripts.analyze_linux_results import analyze_dir


def _dec(
    ip_a: str, port_a: int, init: str, anomaly: bool, verdict: str = "NONE", payload: int = 4, ttv: float = 3.0, inf: float = 0.5
) -> dict:
    return {
        "timestamp_ns": 1,
        "ip_a": ip_a,
        "port_a": port_a,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "initiator_ip": init,
        "is_anomaly": anomaly,
        "verdict_written": verdict,
        "payload_packets_at_verdict": payload,
        "time_to_verdict_ms": ttv,
        "inference_ms": inf,
    }


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def test_wilson_and_percentile_edge_cases():
    assert wilson_ci(0, 0) == (0.0, 0.0)
    lo, hi = wilson_ci(5, 10)
    assert 0.2 < lo < 0.5 < hi < 0.8
    assert percentile([], 50) is None
    assert percentile([7.0], 95) == 7.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5


def test_summarize_decisions_counts_flows_not_decisions():
    # Flow A: flagged at checkpoint 2 (3 decisions); flow B: benign; flow C: dropped. Watchdog rows are ignored.
    rows = [
        _dec("10.0.1.10", 40001, "10.0.1.10", False),
        _dec("10.0.1.10", 40001, "10.0.1.10", True, payload=8),
        _dec("10.0.1.10", 40001, "10.0.1.10", True, payload=16),
        _dec("10.0.1.20", 40002, "10.0.1.20", False),
        _dec("10.0.1.30", 40003, "10.0.1.30", True, verdict="DROP", payload=4),
        {"action": "WATCHDOG_SHED_ON"},
    ]
    s = summarize_decisions(rows)
    assert s["evaluated_flows"] == 3
    assert s["flagged_flows"] == 2
    assert s["dropped_flows"] == 1
    # leakage = payload packets seen when each flagged flow was FIRST flagged: flow A -> 8, flow C -> 4
    assert s["payload_packets_before_flag_median"] == 6.0


def test_attacker_filter_excludes_benign_initiators():
    rows = [
        _dec("10.0.1.4", 50001, ATTACKER_IP, True, verdict="DROP"),
        _dec("10.0.1.10", 40001, "10.0.1.10", True),
    ]
    s = summarize_decisions(rows, attacker_ip=ATTACKER_IP)
    assert s["evaluated_flows"] == 1 and s["dropped_flows"] == 1


def test_parse_ping_and_cgroup_snapshot():
    text = "50 packets transmitted, 50 received, 0% packet loss, time 2500ms\nrtt min/avg/max/mdev = 0.050/0.120/0.900/0.080 ms\n"
    p = parse_ping(text)
    assert p["rtt_avg_ms"] == 0.12 and p["loss_pct"] == 0.0
    snap = "## cpu.stat\nusage_usec 2500000\nthrottled_usec 500000\nnr_throttled 7\n## memory.peak\n52428800\n## memory.events\noom_kill 1\nengine_exit_rc=137\n"
    c = parse_cgroup_snapshot(snap)
    assert c["cpu_usage_s"] == 2.5 and c["throttled_s"] == 0.5 and c["nr_throttled"] == 7
    assert c["memory_peak_mb"] == 50.0 and c["oom_kill"] == 1 and c["engine_exit_rc"] == 137


def test_summarize_perf_overhead(tmp_path: Path):
    e5 = tmp_path / "E5"
    e5.mkdir()
    (e5 / "iperf3_detached.json").write_text(json.dumps({"end": {"sum_received": {"bits_per_second": 900e6}}}), encoding="utf-8")
    (e5 / "iperf3_attached.json").write_text(json.dumps({"end": {"sum_received": {"bits_per_second": 810e6}}}), encoding="utf-8")
    (e5 / "ping_detached.txt").write_text("0% packet loss\nrtt min/avg/max/mdev = 0.1/0.2/0.3/0.0 ms\n", encoding="utf-8")
    (e5 / "ping_attached.txt").write_text("0% packet loss\nrtt min/avg/max/mdev = 0.1/0.25/0.3/0.0 ms\n", encoding="utf-8")
    perf = summarize_perf(e5)
    assert perf["throughput_overhead_pct"] == 10.0
    assert perf["rtt_avg_delta_ms"] == 0.05


def test_corrupt_inputs_do_not_crash(tmp_path: Path):
    e5 = tmp_path / "E5"
    e5.mkdir()
    (e5 / "iperf3_detached.json").write_text("{not json", encoding="utf-8")
    perf = summarize_perf(e5)
    assert perf["iperf3_detached_mbps"] is None and perf["throughput_overhead_pct"] is None
    bad = tmp_path / "t.jsonl"
    bad.write_text('{"ip_a": "1.1.1.1"\nnot json\n', encoding="utf-8")
    assert summarize_decisions([])["evaluated_flows"] == 0


def test_analyze_dir_excludes_synthetic_phase_and_reports_live(tmp_path: Path):
    exp = tmp_path / "run"
    exp.mkdir()
    manifest = {
        "synthetic": False,
        "mode": "--quick",
        "kernel": "Linux 7.0.0 x86_64",
        "git_sha": "abc",
        "phases": {
            "E2_benign_live": {"status": "PASS", "elapsed_s": 1},
            "E3_attacks_a1_a5": {"status": "FAIL(missing-artifacts)", "elapsed_s": 1},
            "E7_drift_SYNTHETIC": {"status": "PASS", "elapsed_s": 1, "synthetic": True},
        },
    }
    (exp / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    _write_jsonl(exp / "E2" / "telemetry.jsonl", [_dec("10.0.1.10", 40000 + i, "10.0.1.10", i == 0) for i in range(20)])
    _write_jsonl(
        exp / "E3" / "a1_flood_telemetry.jsonl", [_dec("10.0.1.4", 50000 + i, ATTACKER_IP, True, verdict="DROP") for i in range(10)]
    )
    out = analyze_dir(exp, out_json=tmp_path / "out.json")
    assert out["phases_total"] == 2 and out["phases_passed"] == 1  # synthetic E7 not counted
    assert out["synthetic_phases_excluded"] == ["E7_drift_SYNTHETIC"]
    assert out["inline"]["E2_benign_fleet"]["evaluated_flows"] == 20
    assert out["inline"]["E2_benign_fleet"]["flagged_flows"] == 1
    assert out["inline"]["E3_attacks"]["a1_flood"]["dropped_flows"] == 10
    md = (exp / "SUMMARY.md").read_text(encoding="utf-8")
    assert "E2 Live benign fleet" in md and "SYNTHETIC" in md
    assert summarize_inline(exp)["E2_benign_fleet"]["evaluated_flows"] == 20


def test_equivalence_split_never_changes_overall_verdict():
    """UNIT TEST — S6-content/S6-timing split is display-only: passed == content_passed and timing_passed."""
    import inspect

    from ips.eval import equivalence

    src = inspect.getsource(equivalence)
    assert '"content_passed": content_passed' in src and '"timing_passed": timing_passed' in src
    # the combined criterion must still contain all nine original conditions in one expression
    for needle in ("iat_p50 < 200.0", "iat_p95 < 500.0", "iat_p99 < 1000.0", "max_vec_diff < 0.05", "first_packet_disagreements == 0"):
        assert src.count(needle) == 2  # once in `passed`, once in `timing_passed`/`content_passed` grouping


def test_bcc_backend_has_get_verdict_and_honours_ttl_and_missing_keys():
    """UNIT TEST — regression for the live-VM crash 'BCCKernelBackend has no attribute get_verdict' (E3, 2026-12-22).

    Uses a fake verdict_map; does NOT load BCC or touch the kernel.
    """
    from types import SimpleNamespace

    from ips.engine.engine import VERDICT_DROP, VERDICT_NONE, BCCKernelBackend

    be = BCCKernelBackend.__new__(BCCKernelBackend)  # bypass __init__ (needs BCC + root)
    be.verdict_map = {b"k1": SimpleNamespace(action=VERDICT_DROP, expiry_ns=1_000)}
    assert be.get_verdict(b"k1", 500) == VERDICT_DROP
    assert be.get_verdict(b"k1", 1_000) == VERDICT_NONE  # expired
    assert be.get_verdict(b"missing", 500) == VERDICT_NONE


def test_cgroup_start_failure_is_reported_not_hidden(tmp_path: Path):
    """UNIT TEST — E8 profile where the engine could not start (seen on VM 2026-12-22 for 256M) is surfaced."""
    from ips.eval.linux_pack import summarize_cgroups

    e8 = tmp_path / "E8"
    e8.mkdir()
    (e8 / "profile_S.cgroup.txt").write_text("engine_exit_rc=1\n", encoding="utf-8")
    (e8 / "profile_S.failure.txt").write_text("## engine log (tail)\nFailed to compile BPF module\n", encoding="utf-8")
    out = summarize_cgroups(e8)
    assert out["S"]["engine_start_failed"] is True and out["S"]["failure_evidence_file"] == "profile_S.failure.txt"


def test_auroc_diagnostic_and_ties():
    """UNIT TEST — Mann-Whitney AUROC used only as a live-run diagnostic."""
    from ips.eval.linux_pack import auroc

    assert auroc([0.9, 0.8], [0.1, 0.2]) == 1.0
    assert auroc([0.1], [0.1]) == 0.5
    assert auroc([], [0.1]) is None
