"""Byte counting of the replay tool and the leakage arithmetic (no root, no testbed)."""

import json
import socket
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from analyze_enforcement_leakage import after_split, analyse_pass  # noqa: E402

from traffic.replay_flows import play_one, recv_exact, serve  # noqa: E402

PROFILE = {"idx": 0, "is_attack": 1, "sizes": [100, 200, 300, 400, 50, 60], "dirs": [0, 1, 0, 1, 0, 1], "gaps_ms": [1, 1, 1, 1, 1]}


def test_partial_receive_is_counted():
    a, b = socket.socketpair()
    a.sendall(b"x" * 10)
    a.close()
    got = [0]
    try:
        recv_exact(b, 25, got)
    except ConnectionError:
        pass
    assert got[0] == 10
    b.close()


def test_after_split_counts_only_packets_after_the_checkpoint():
    # packets 5 and 6 are after k=4: 50 bytes to the server, 60 to the client
    assert after_split(PROFILE, 4, 400, 600) == (110, 0)
    assert after_split(PROFILE, 4, 450, 600) == (110, 50)
    assert after_split(PROFILE, 4, 450, 660) == (110, 110)


def test_analyse_pass():
    drop = {"verdict_written": "DROP", "initiator_ip": "10.0.1.4", "initiator_port": 22000, "checkpoint_n": 4, "kernel_to_verdict_ms": 2.0}
    res = analyse_pass([PROFILE], {0: 400}, {0: 600}, [drop], 22000)["c2"]
    assert res["bytes_total"] == 1110 and res["bytes_delivered"] == 1000
    assert res["stopped_share"] == 1.0 and res["of_those_leaked"] == 0 and res["dropped_flows_with_packets_left"] == 1


def test_full_window_over_loopback_delivers_every_byte(tmp_path):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        base = s.getsockname()[1]
    ready, rx_log = tmp_path / "ready", tmp_path / "rx.jsonl"
    threading.Thread(target=serve, args=([PROFILE], "127.0.0.1", port, base, str(ready), str(rx_log), True), daemon=True).start()
    for _ in range(100):
        if ready.exists():
            break
        time.sleep(0.02)
    result = play_one(PROFILE, "127.0.0.1", port, base, full_window=True)
    assert result["completed"] and result["rx_bytes"] == 660
    records = []
    for _ in range(100):
        records = [json.loads(line) for line in rx_log.read_text().splitlines()] if rx_log.exists() else []
        if len(records) == 2:
            break
        time.sleep(0.05)
    assert records[-1] == {"idx": 0, "event": "end", "rx_bytes": 450}


def test_orchestration_with_real_replay_processes_and_no_testbed(tmp_path):
    """One control and one enforce pass over loopback; only namespaces and the engine are replaced."""
    from run_enforcement_leakage import open_connections, one_pass
    from run_live_detection import Runner

    class Local(Runner):
        def in_ns(self, ns, *cmd):
            return [*cmd, "--target", "127.0.0.1"] if "client" in cmd else list(cmd)

        def engine(self, d, name, mode, duration, extra=None):
            (d / f"{name}_telemetry.jsonl").write_text("")

        def engine_done(self, proc, d, name):
            assert open_connections(d / f"{name}_server_rx.jsonl") == 0

    profiles = tmp_path / "profiles.json"
    profiles.write_text(json.dumps({"profiles": [PROFILE, {**PROFILE, "idx": 1, "is_attack": 0}]}))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        base = s.getsockname()[1]
    run = Local(tmp_path, {}, False)
    try:
        one_pass(run, tmp_path, "control", "observe", base, str(profiles), 0)
    finally:
        for proc, fh in run.procs:
            run.stop(proc, grace=5)
            fh.close()
    client = json.loads((tmp_path / "control_client.json").read_text())
    server = [json.loads(line) for line in (tmp_path / "control_server_rx.jsonl").read_text().splitlines()]
    assert sum(f["rx_bytes"] for f in client["flows"]) + sum(r.get("rx_bytes", 0) for r in server) == 2 * 1110


def test_incomplete_pass_is_reported(tmp_path):
    from analyze_enforcement_leakage import completeness_problems

    def write(client_ids, events):
        (tmp_path / "rep1_client.json").write_text(json.dumps({"flows": [{"idx": i} for i in client_ids]}))
        (tmp_path / "rep1_server_rx.jsonl").write_text("".join(json.dumps({"idx": i, "event": e}) + "\n" for i, e in events))
        (tmp_path / "rep1_telemetry.jsonl").write_text(json.dumps({"verdict_written": "DROP"}) + "\n")

    assert completeness_problems(tmp_path, "rep1", {0, 1})[0].startswith("rep1: missing")
    write([0, 1], [(0, "start"), (0, "end"), (1, "start"), (1, "end")])
    assert completeness_problems(tmp_path, "rep1", {0, 1}) == []
    write([0], [(0, "start")])
    assert len(completeness_problems(tmp_path, "rep1", {0, 1})) == 2
    (tmp_path / "rep1_telemetry.jsonl").write_text("")
    assert len(completeness_problems(tmp_path, "rep1", {0, 1})) == 3


def test_duplicates_missing_server_proof_and_benefit(tmp_path):
    from analyze_enforcement_leakage import completeness_problems, receiver_benefit

    (tmp_path / "control_client.json").write_text(json.dumps({"flows": [{"idx": 0, "completed": True}, {"idx": 1, "completed": True}]}))
    rows = [(0, "start"), (0, "end"), (0, "start"), (0, "end")]
    (tmp_path / "control_server_rx.jsonl").write_text("".join(json.dumps({"idx": i, "event": e}) + "\n" for i, e in rows))
    (tmp_path / "control_telemetry.jsonl").write_text("")
    found = " ".join(completeness_problems(tmp_path, "control", {0, 1}))
    assert "duplicate" in found and "no server record" in found
    passes = {"control": {"c2": {"bytes_delivered": 1000}}, "rep1": {"c2": {"bytes_delivered": 250}}}
    assert receiver_benefit(passes) == {"rep1": {"c2": 0.75}}
