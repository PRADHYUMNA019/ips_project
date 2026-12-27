"""UNIT TEST — replay profiles, loopback replay, runner dry-run and analyzer (made-up numbers, not results)."""

import json
import socket
import subprocess
import sys
import time
from pathlib import Path

import pandas as pd
import pytest

from ips.eval.live_detection import markdown, summarize
from ips.eval.replay import MAX_PAYLOAD, flagged, original_window, profile_from_row, select_rows
from ips.features import build_early_vector, get_feature_names

REPO = Path(__file__).resolve().parents[1]
MODELS = REPO / "artifacts" / "models_v1"


def _row(sizes, dirs, gaps_ms, is_attack=0, capture="cap"):
    vec = build_early_vector(sizes, dirs, gaps_ms, early_n=16)
    row = dict(zip(get_feature_names(16), (float(v) for v in vec)))
    row.update(raw_valid_len=len(sizes), is_attack=is_attack, session_id=capture)
    return row


def test_original_window_inverts_the_feature_encoding():
    sizes, dirs, gaps = [200, 1500, 64, 40, 900], [0, 1, 0, 0, 1], [0.5, 12.0, 250.0, 0.01]
    got_sizes, got_dirs, got_gaps = original_window(pd.Series(_row(sizes, dirs, gaps)))
    assert got_sizes == sizes and got_dirs == dirs
    assert got_gaps == pytest.approx(gaps, rel=1e-3, abs=1e-3)


def test_profile_records_clipping():
    prof = profile_from_row(pd.Series(_row([1500, 100], [0, 1], [60_000.0], is_attack=1)), 3)
    assert prof["sizes"] == [MAX_PAYLOAD, 100] and prof["sizes_modified"] and prof["gaps_capped"]
    assert prof["original"]["sizes"] == [1500, 100] and prof["idx"] == 3 and prof["is_attack"] == 1


def test_select_rows_is_deterministic_and_stratified():
    df = pd.DataFrame({"is_attack": [0] * 30 + [1] * 10})
    a, b = select_rows(df, 5, 1), select_rows(df, 5, 1)
    assert a == b and len(a) == 10
    assert int(df.iloc[a]["is_attack"].sum()) == 5


def test_flagged_is_any_checkpoint():
    tau = {"4": 0.5, "8": 0.5}
    assert flagged({"4": 0.1, "8": 0.6}, tau) and not flagged({"4": 0.5}, tau) and not flagged({}, tau)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_replay_client_and_server_complete_on_loopback(tmp_path):
    rows = [
        _row([100, 1400, 60, 60, 500], [0, 1, 0, 0, 1], [1.0, 2.0, 0.0, 1.0]),
        _row([300, 200], [1, 0], [1.0], is_attack=1),
    ]
    profiles = tmp_path / "p.json"
    profiles.write_text(json.dumps({"profiles": [profile_from_row(pd.Series(r), i) for i, r in enumerate(rows)]}))
    port, ready, out = _free_port(), tmp_path / "ready", tmp_path / "client.json"
    cmd = [sys.executable, str(REPO / "traffic" / "replay_flows.py")]
    common = ["--profiles", str(profiles), "--port", str(port), "--base-port", "21000"]
    server = subprocess.Popen([*cmd, "server", *common, "--ready-file", str(ready)], cwd=REPO)
    try:
        for _ in range(200):
            if ready.exists():
                break
            time.sleep(0.05)
        subprocess.run([*cmd, "client", *common, "--target", "127.0.0.1", "--out", str(out)], cwd=REPO, check=True, timeout=60)
    finally:
        server.kill()
        server.wait()
    result = json.loads(out.read_text())
    assert result["completed"] == result["total"] == 2, result


def test_replay_client_refuses_public_targets(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(REPO / "traffic" / "replay_flows.py"), "probe", "--target", "8.8.8.8", "--count", "1"],
        cwd=REPO, capture_output=True, text=True, timeout=30,
    )  # fmt: skip
    assert proc.returncode != 0 and "SAFETY GUARD" in proc.stderr


def test_runner_dry_run_covers_all_phases(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "run_live_detection.py"), "--dry-run", "--out", str(tmp_path)],
        cwd=REPO, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert sorted(manifest["phases"]) == ["L1", "L2", "L3", "L4", "L5", "L6"]
    assert len(manifest["model_sha256"]) == 3
    for needle in ("replay_flows.py server", "replay_flows.py client", "--workers 32", "xdp_pass.py", "--model-dir"):
        assert needle in proc.stdout


def test_analyzer_on_made_up_run(tmp_path):
    prof = profile_from_row(pd.Series(_row([100, 200, 300, 400], [0, 1, 0, 1], [1.0, 1.0, 1.0], is_attack=1)), 0)
    prof["offline_as_sent"] = prof["offline_original"] = {"4": 9.0}
    (tmp_path / "profiles.json").write_text(json.dumps({"profiles": [prof]}))
    manifest = {"params": {"reps": 1}, "phases": {p: {"status": "PASS"} for p in ("L1", "L2", "L4", "L5", "L6")}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    for phase in ("L1", "L2", "L4", "L5", "L6"):
        (tmp_path / phase).mkdir()
    dec = {"initiator_ip": "10.0.1.4", "initiator_port": 20000, "first_ts_ns": 1, "checkpoint_n": 4, "score": 9.0, "scorer": "onnx"}
    ev = {"initiator_ip": "10.0.1.4", "initiator_port": 20000, "sizes": prof["sizes"], "dirs": prof["dirs"], "iat_ns": [1_000_000] * 3}
    (tmp_path / "L2" / "rep1_telemetry.jsonl").write_text(json.dumps(dec) + "\n")
    (tmp_path / "L2" / "rep1_events.jsonl").write_text(json.dumps(ev) + "\n")
    metrics = {"model_source": "manifest", "backend_stats": {"pkts_dropped_tier0": 0}}
    (tmp_path / "L2" / "rep1_metrics.jsonl").write_text(json.dumps(metrics) + "\n")
    (tmp_path / "L4" / "rep1_metrics.jsonl").write_text(json.dumps({"backend_stats": {"pkts_dropped_tier0": 7}}) + "\n")
    (tmp_path / "L4" / "rep1_probe.json").write_text(json.dumps({"attempts": 20, "succeeded": 20}))

    res = summarize(tmp_path, tmp_path / "profiles.json", MODELS)
    rep1 = res["L2"]["rep1"]
    assert rep1["valid"]
    assert rep1["alpha_0.001"]["live_c2_recall"]["hits"] == 1
    assert rep1["alpha_0.001"]["live_offline_agreement"]["rate"] == 1.0
    assert not res["L2"]["enforce"]["valid"]
    assert res["L4"]["rep1"]["pass"]
    assert res["L5"]["rep1"]["beacon_alerted"] is False
    text = markdown(res)
    assert "VALID" in text and "INVALID" in text and "n/a" in text


def test_replay_pacer_keeps_new_connections_under_the_tier0_limit():
    from traffic.replay_flows import MAX_NEW_PER_S, Pacer

    assert MAX_NEW_PER_S < 50
    pacer = Pacer(100.0)
    start = time.monotonic()
    for _ in range(6):
        pacer.wait()
    assert time.monotonic() - start >= 0.049


def test_demo_flows_are_chosen_by_replay_time_only():
    sys.path.insert(0, str(REPO / "scripts"))
    from demo_live import pick_flows

    def prof(i, attack, n, gap):
        return {"idx": i, "is_attack": attack, "sizes": [10] * n, "dirs": [0] * n, "gaps_ms": [gap] * (n - 1)}

    profiles = [prof(0, 1, 16, 9.0), prof(1, 1, 16, 1.0), prof(2, 1, 5, 0.1), prof(3, 0, 8, 2.0), prof(4, 0, 8, 1.0)]
    chosen = pick_flows(profiles, 1)
    assert [(p["idx"], p["is_attack"], p["gaps_ms"][0]) for p in chosen] == [(0, 1, 1.0), (1, 0, 1.0)]
