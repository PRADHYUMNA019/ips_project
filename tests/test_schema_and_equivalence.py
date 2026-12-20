#!/usr/bin/env python3
"""
tests/test_schema_and_equivalence.py — V1 unit tests for WP6 (schema.py, ebpf/ips_engine.c, equivalence.py).
"""

import os
import json
import socket
import ctypes
import pytest
import dpkt

from ips.engine.schema import (
    SCHEMA_VERSION,
    generate_c_header,
    make_ctypes_schemas,
    make_flow_key,
    flow_key_to_canonical_tuple,
    event_to_dict,
    ip_to_u32,
)
from ips.eval.equivalence import (
    extract_raw_pcap_flows,
    load_kernel_events_jsonl,
    compare_flows,
    write_equivalence_report,
)


def test_c_header_and_ctypes_sync_across_early_n():
    """Verify changing early_n / checkpoints updates C header macros and ctypes struct sizes consistently (F10, C1)."""
    for n in (4, 8, 12, 16, 24):
        cfg = {"system": {"early_n": n, "flow_map_max": 2048, "verdict_map_max": 4096}}
        hdr = generate_c_header(cfg)
        assert f"#define EARLY_N {n}" in hdr
        assert f"#define EARLY_N_MINUS_1 {n - 1}" in hdr
        assert "#define SCHEMA_VERSION 4" in hdr
        assert "#define FLOW_IDLE_NS" in hdr

        schemas = make_ctypes_schemas(n)
        assert ctypes.sizeof(schemas.FlowKey) == 16
        assert ctypes.sizeof(schemas.VerdictEntry) == 16
        assert ctypes.sizeof(schemas.CfgEntry) == 16
        assert ctypes.sizeof(schemas.StatsEntry) == 72
        # EarlyFlowEvent exact size and 8-byte alignment for ringbuf_reserve
        expected_event_sizes = {4: 96, 8: 136, 12: 184, 16: 224, 24: 312}
        assert ctypes.sizeof(schemas.EarlyFlowEvent) == expected_event_sizes[n]
        assert ctypes.sizeof(schemas.EarlyFlowEvent) % 8 == 0

    default_hdr = generate_c_header()
    assert "#define NUM_CHECKPOINTS 3" in default_hdr
    assert "#define CKPT_0 4" in default_hdr
    assert "#define CKPT_1 8" in default_hdr
    assert "#define CKPT_2 16" in default_hdr
    assert "#define EARLY_N 16" in default_hdr


def test_flow_record_lifecycle_and_reinit_a1():
    """A1 (DEF-03): Verify Python model of fast path re-initializes on 5-tuple reuse and idle timeout."""
    from ips.engine.engine import MockBPFBackend

    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    t0 = 1_000_000_000

    # 1. First connection: send 4 payload packets -> triggers checkpoint 0 (N=4)
    emitted_1 = []
    for i in range(4):
        act, ev = backend.simulate_packet("10.0.1.11", 50001, "10.0.2.10", 8883, "TCP", 100, 0, t0 + i * 100_000_000)
        if ev:
            emitted_1.append(ev)
    assert len(emitted_1) == 1
    assert emitted_1[0]["checkpoint_idx"] == 0

    # Close connection with FIN flag (0x01)
    backend.simulate_packet("10.0.1.11", 50001, "10.0.2.10", 8883, "TCP", 0, 0, t0 + 500_000_000, tcp_flags=0x01)

    # 2. Second connection on the SAME 5-tuple starts with SYN: must reset state and emit checkpoint 0 again!
    t1 = t0 + 2_000_000_000
    emitted_2 = []
    # Send SYN
    backend.simulate_packet("10.0.1.11", 50001, "10.0.2.10", 8883, "TCP", 0, 0, t1, tcp_flags=0x02, is_syn_only=True)
    # Send 4 payload packets
    for i in range(4):
        act, ev = backend.simulate_packet("10.0.1.11", 50001, "10.0.2.10", 8883, "TCP", 120, 0, t1 + 10_000_000 + i * 100_000_000)
        if ev:
            emitted_2.append(ev)
    assert len(emitted_2) == 1, "Second connection on reused 5-tuple must emit checkpoint event!"
    assert emitted_2[0]["checkpoint_idx"] == 0

    # 3. SYN retransmit on fresh flow without FIN/RST (valid_len == 0): must NOT reset
    t2 = t1 + 10_000_000_000
    backend.simulate_packet("10.0.1.12", 50002, "10.0.2.10", 8883, "TCP", 0, 0, t2, tcp_flags=0x02, is_syn_only=True)
    fk_retrans = bytes(make_flow_key("10.0.1.12", 50002, "10.0.2.10", 8883, "TCP"))
    orig_ts = backend.flow_state[fk_retrans]["first_ts_ns"]
    # Retransmit SYN 1 second later
    backend.simulate_packet("10.0.1.12", 50002, "10.0.2.10", 8883, "TCP", 0, 0, t2 + 1_000_000_000, tcp_flags=0x02, is_syn_only=True)
    assert backend.flow_state[fk_retrans]["first_ts_ns"] == orig_ts, "SYN retransmit on fresh flow must not reset first_ts_ns"

    # 4. Idle timeout: connection idles for > flow_idle_ns (default 120s) -> next packet restarts flow
    t3 = t2 + 200_000_000_000  # 200s later (> 120s)
    # Send 4 packets
    emitted_idle = []
    for i in range(4):
        act, ev = backend.simulate_packet("10.0.1.12", 50002, "10.0.2.10", 8883, "TCP", 90, 0, t3 + i * 100_000_000)
        if ev:
            emitted_idle.append(ev)
    assert len(emitted_idle) == 1, "Idled-out flow must restart and emit checkpoint event"


def test_checkpoint_retry_and_shed_counters_a2():
    """A2: Verify checkpoint retry on ringbuffer exhaustion and skipped emission during load shedding."""
    from ips.engine.engine import MockBPFBackend

    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    t0 = 1_000_000_000

    # 1. Simulate load-shedding active: packet reaching N=4 skips emission, counts ckpt_skipped_shed, emitted_mask stays 0
    backend.set_shed(1)
    for i in range(4):
        act, ev = backend.simulate_packet("10.0.1.13", 50003, "10.0.2.10", 8883, "TCP", 100, 0, t0 + i * 100_000_000)
        assert ev is None
    assert backend.stats["ckpt_skipped_shed"] == 1
    fk = bytes(make_flow_key("10.0.1.13", 50003, "10.0.2.10", 8883, "TCP"))
    assert backend.flow_state[fk]["emitted_mask"] == 0, "emitted_mask must remain unset while shedding"

    # Turn off shedding: next packet (packet 5) must retry checkpoint 0 and successfully emit!
    backend.set_shed(0)
    act, ev = backend.simulate_packet("10.0.1.13", 50003, "10.0.2.10", 8883, "TCP", 100, 0, t0 + 500_000_000)
    assert ev is not None, "Checkpoint must retry after shedding is disabled"
    assert ev["checkpoint_idx"] == 0
    assert backend.flow_state[fk]["emitted_mask"] == 1

    # 2. Simulate ringbuffer full failure: packet reaching N=8 fails reserve, counts ckpt_retry, emitted_mask stays 1
    backend.simulate_ringbuf_full = True
    for i in range(3):  # packets 6, 7, 8
        act, ev = backend.simulate_packet("10.0.1.13", 50003, "10.0.2.10", 8883, "TCP", 100, 0, t0 + 600_000_000 + i * 100_000_000)
        assert ev is None
    assert backend.stats["ckpt_retry"] == 1
    assert backend.flow_state[fk]["emitted_mask"] == 1, "Checkpoint 1 bit must remain unset on ringbuf drop"

    # Recover ringbuffer: next packet (packet 9) retries checkpoint 1 and successfully emits!
    backend.simulate_ringbuf_full = False
    act, ev = backend.simulate_packet("10.0.1.13", 50003, "10.0.2.10", 8883, "TCP", 100, 0, t0 + 1_000_000_000)
    assert ev is not None
    assert ev["checkpoint_idx"] == 1
    assert backend.flow_state[fk]["emitted_mask"] == 3


def test_40_packet_flow_exact_3_checkpoints_no_event_storm_1c():
    """
    1c (V1 model of C control flow): Feed 40 payload packets to one flow and assert
    exactly 3 events (checkpoints 4, 8, 16), zero event storm after N=16, and verify
    that a ring-buffer-full period delays but does not duplicate or lose events.
    """
    from ips.engine.engine import MockBPFBackend

    backend = MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])
    t0 = 1_000_000_000

    # Part 1: Normal 40-packet flow -> must emit at pkt 4, 8, 16 ONLY (total 3 events)
    emitted_normal = []
    for pkt_num in range(1, 41):
        _, ev = backend.simulate_packet("10.0.1.14", 51001, "10.0.2.10", 8443, "TCP", 120, pkt_num % 2, t0 + pkt_num * 10_000_000)
        if ev is not None:
            emitted_normal.append((pkt_num, ev["checkpoint_idx"], ev["valid_len"]))

    assert len(emitted_normal) == 3, f"Expected exactly 3 events over 40 packets, got {len(emitted_normal)}: {emitted_normal}"
    assert [x[0] for x in emitted_normal] == [4, 8, 16]
    assert [x[1] for x in emitted_normal] == [0, 1, 2]
    assert backend.stats["events_emitted"] == 3

    # Part 2: 40-packet flow with ring-buffer-full periods during pkts 4..6 and 16..19
    emitted_delayed = []
    for pkt_num in range(1, 41):
        backend.simulate_ringbuf_full = (4 <= pkt_num <= 6) or (16 <= pkt_num <= 19)
        _, ev = backend.simulate_packet("10.0.1.15", 51002, "10.0.2.10", 8443, "TCP", 120, pkt_num % 2, t0 + pkt_num * 10_000_000)
        if ev is not None:
            emitted_delayed.append((pkt_num, ev["checkpoint_idx"], ev["valid_len"]))

    assert len(emitted_delayed) == 3, f"Expected 3 events after delayed recovery, got {len(emitted_delayed)}: {emitted_delayed}"
    assert [x[1] for x in emitted_delayed] == [0, 1, 2], "All 3 checkpoints must be emitted in order without loss or duplication"
    assert [x[0] for x in emitted_delayed] == [7, 8, 20], (
        f"Expected delayed emission at pkts [7, 8, 20], got {[x[0] for x in emitted_delayed]}"
    )
    assert backend.stats["events_emitted"] == 6
    assert backend.stats["ckpt_retry"] == 7  # 3 retries for ckpt 0 (pkts 4,5,6) + 4 retries for ckpt 2 (pkts 16,17,18,19)


def test_flow_key_canonical_symmetry():
    """Verify FlowKey produces identical canonical key regardless of packet direction."""
    fk1 = make_flow_key("10.0.1.11", 50123, "10.0.2.10", 8443, "TCP")
    fk2 = make_flow_key("10.0.2.10", 8443, "10.0.1.11", 50123, "TCP")
    assert bytes(fk1) == bytes(fk2)
    tup = flow_key_to_canonical_tuple(fk1)
    assert tup == ("10.0.1.11", 50123, "10.0.2.10", 8443, "TCP")


def test_early_flow_event_roundtrip():
    """Verify EarlyFlowEvent ctypes struct serializes cleanly via event_to_dict."""
    schemas = make_ctypes_schemas(12)
    ev = schemas.EarlyFlowEvent()
    ev.schema_version = SCHEMA_VERSION
    ev.proto = 6
    ev.valid_len = 4
    ev.flags_seen = 0x18
    ev.ip_a = ip_to_u32("10.0.1.11")
    ev.port_a = 49152
    ev.ip_b = ip_to_u32("10.0.2.10")
    ev.port_b = 8883
    ev.initiator_ip = ip_to_u32("10.0.1.11")
    ev.initiator_port = 49152
    ev.total_pkts = 7
    ev.total_bytes = 640
    ev.first_ts_ns = 1_000_000_000
    ev.last_ts_ns = 1_050_000_000

    for i, sz in enumerate([210, 140, 95, 120]):
        ev.sizes[i] = sz
    for i, d in enumerate([0, 1, 0, 1]):
        ev.dirs[i] = d
    for i, dt in enumerate([10_000_000, 15_000_000, 25_000_000]):
        ev.iat_ns[i] = dt

    d = event_to_dict(ev)
    assert d["schema_version"] == 4
    assert d["checkpoint_idx"] == 0
    assert d["proto"] == "TCP"
    assert d["ip_a"] == "10.0.1.11"
    assert d["ip_b"] == "10.0.2.10"
    assert d["sizes"] == [210, 140, 95, 120]
    assert d["dirs"] == [0, 1, 0, 1]
    assert d["iat_ns"] == [10_000_000, 15_000_000, 25_000_000]


def test_equivalence_verifier_pass_and_mismatch(tmp_path):
    """Build a synthetic pcap + kernel JSONL fixture and verify 100% equivalence (N6)."""
    pcap_path = str(tmp_path / "test_equiv.pcap")
    jsonl_path = str(tmp_path / "test_equiv.jsonl")
    report_path = str(tmp_path / "report.md")

    early_n = 6
    flows_spec = [
        ("10.0.1.11", 51001, "10.0.2.10", 8443, [180, 950, 64, 128, 256, 90], [0, 1, 0, 1, 0, 1]),
        ("10.0.1.21", 52002, "10.0.2.10", 8883, [120, 80, 48, 48, 60, 60], [0, 1, 0, 1, 0, 1]),
    ]

    with open(pcap_path, "wb") as pf, open(jsonl_path, "w", encoding="utf-8") as jf:
        writer = dpkt.pcap.Writer(pf)
        base_ts = 1700000000.0
        for f_idx, (lip, lport, wip, wport, sizes, dirs) in enumerate(flows_spec):
            t_cur = base_ts + f_idx * 10.0
            # Pure SYN (0-byte payload, should be ignored by both kernel & offline feature vector)
            syn_tcp = dpkt.tcp.TCP(sport=lport, dport=wport, flags=dpkt.tcp.TH_SYN, data=b"")
            syn_ip = dpkt.ip.IP(src=socket.inet_aton(lip), dst=socket.inet_aton(wip), p=dpkt.ip.IP_PROTO_TCP, data=syn_tcp)
            syn_ip.len = len(syn_ip)
            writer.writepkt(bytes(dpkt.ethernet.Ethernet(data=syn_ip)), ts=t_cur)

            iats_ns = []
            prev_ts_ns = None
            for p_i, (sz, d) in enumerate(zip(sizes, dirs)):
                t_cur += 0.020 * (p_i + 1)
                src = lip if d == 0 else wip
                dst = wip if d == 0 else lip
                sp = lport if d == 0 else wport
                dp = wport if d == 0 else lport
                tcp = dpkt.tcp.TCP(sport=sp, dport=dp, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH, data=b"A" * sz)
                ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
                ip.len = len(ip)
                writer.writepkt(bytes(dpkt.ethernet.Ethernet(data=ip)), ts=t_cur)
                cur_ns = int(round(t_cur * 1e9))
                if prev_ts_ns is not None:
                    iats_ns.append((cur_ns - prev_ts_ns) + 15_000)  # 15 us simulated kernel-vs-libpcap delta
                prev_ts_ns = cur_ns

            ev_obj = {
                "event_type": "EARLY_FLOW",
                "schema_version": 2,
                "ip_a": lip,
                "port_a": lport,
                "ip_b": wip,
                "port_b": wport,
                "proto": "TCP",
                "sizes": sizes,
                "dirs": dirs,
                "iat_ns": iats_ns,
            }
            jf.write(json.dumps(ev_obj) + "\n")

    pcap_flows = extract_raw_pcap_flows(pcap_path, early_n=early_n)
    kern_events = load_kernel_events_jsonl(jsonl_path)
    metrics = compare_flows(pcap_flows, kern_events, early_n=early_n)
    write_equivalence_report(metrics, report_path)

    assert metrics["matched_flows"] == 2
    assert metrics["size_exact_match_rate"] == 1.0
    assert metrics["dir_exact_match_rate"] == 1.0
    assert metrics["iat_diff_p99_us"] == pytest.approx(15.0, abs=1.0)
    assert metrics["passed"] is True
    assert os.path.exists(report_path)

    # Corrupt one size and verify equivalence fails
    kern_events[0]["sizes"][0] = 999
    bad_metrics = compare_flows(pcap_flows, kern_events, early_n=early_n)
    assert bad_metrics["size_exact_match_rate"] == 0.5
    assert bad_metrics["passed"] is False


def test_ebpf_c_sources_present_and_valid():
    """Static verification of ebpf/ips_engine.c and ebpf/xdp_v1.c (F11)."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    v2_path = os.path.join(repo_root, "ebpf", "ips_engine.c")
    v1_path = os.path.join(repo_root, "ebpf", "xdp_v1.c")
    assert os.path.exists(v2_path)
    assert os.path.exists(v1_path)

    with open(v2_path, "r", encoding="utf-8") as f:
        src = f.read()
    for token in (
        "verdict_map",
        "flow_state",
        "tier0_map",
        "cfg_map",
        "stats_map",
        "BPF_RINGBUF_OUTPUT",
        "xdp_ips_prog",
        "emitted_mask",
        "checkpoint_idx",
    ):
        assert token in src


def test_multi_checkpoint_equivalence():
    """C1 / N6: Verify per-checkpoint equivalence across checkpoints [4, 8, 16] and short flows ending at 6."""
    sizes_16 = [100 + i * 10 for i in range(16)]
    dirs_16 = [i % 2 for i in range(16)]
    iats_15 = [10_000_000] * 15

    # Flow 1: reaches all 3 checkpoints (4, 8, 16)
    pf_full = {
        "ip_a": "10.0.1.11",
        "port_a": 50001,
        "ip_b": "10.0.2.10",
        "port_b": 8443,
        "proto": "TCP",
        "sizes": sizes_16,
        "dirs": dirs_16,
        "iat_ns": iats_15,
        "valid_len": 16,
    }
    # Flow 2: short flow of 6 packets, only reaches checkpoint 4
    pf_short = {
        "ip_a": "10.0.1.21",
        "port_a": 50002,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": sizes_16[:6],
        "dirs": dirs_16[:6],
        "iat_ns": iats_15[:5],
        "valid_len": 6,
    }

    kernel_events = [
        # Flow 1 checkpoints: 4, 8, 16
        {
            "ip_a": "10.0.1.11",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8443,
            "proto": "TCP",
            "valid_len": 4,
            "checkpoint_idx": 0,
            "sizes": sizes_16[:4],
            "dirs": dirs_16[:4],
            "iat_ns": iats_15[:3],
        },
        {
            "ip_a": "10.0.1.11",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8443,
            "proto": "TCP",
            "valid_len": 8,
            "checkpoint_idx": 1,
            "sizes": sizes_16[:8],
            "dirs": dirs_16[:8],
            "iat_ns": iats_15[:7],
        },
        {
            "ip_a": "10.0.1.11",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8443,
            "proto": "TCP",
            "valid_len": 16,
            "checkpoint_idx": 2,
            "sizes": sizes_16[:16],
            "dirs": dirs_16[:16],
            "iat_ns": iats_15[:15],
        },
        # Flow 2 checkpoint: 4 only (short flow ends at 6)
        {
            "ip_a": "10.0.1.21",
            "port_a": 50002,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "valid_len": 4,
            "checkpoint_idx": 0,
            "sizes": sizes_16[:4],
            "dirs": dirs_16[:4],
            "iat_ns": iats_15[:3],
        },
    ]

    metrics = compare_flows([pf_full, pf_short], kernel_events, early_n=16)
    assert metrics["passed"] is True
    assert metrics["matched_flows"] == 4
    assert metrics["per_checkpoint"]["4"]["matched_events"] == 2
    assert metrics["per_checkpoint"]["8"]["matched_events"] == 1
    assert metrics["per_checkpoint"]["16"]["matched_events"] == 1
    assert metrics["per_checkpoint"]["4"]["size_exact_match_rate"] == 1.0
    assert metrics["per_checkpoint"]["8"]["size_exact_match_rate"] == 1.0
    assert metrics["per_checkpoint"]["16"]["size_exact_match_rate"] == 1.0


def test_ctypes_struct_field_offsets_and_python314_layout():
    """Verify exact byte offsets & sizes match ebpf/ips_engine.c C structs and emit zero DeprecationWarnings."""
    import sys
    import warnings
    from ips.engine.schema import FlowKey, VerdictEntry, CfgEntry, StatsEntry, make_early_flow_event_cls

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        ev_cls = make_early_flow_event_cls(16)
    dep_msgs = [str(w.message) for w in caught if issubclass(w.category, DeprecationWarning)]
    assert dep_msgs == [], f"Unexpected DeprecationWarnings from schema creation: {dep_msgs}"

    if sys.version_info >= (3, 14):
        for cls in (FlowKey, VerdictEntry, CfgEntry, StatsEntry, ev_cls):
            assert getattr(cls, "_layout_", None) == "ms"

    # Exact byte-for-byte ABI match against ebpf/ips_engine.c __attribute__((packed)) structs
    assert ctypes.sizeof(FlowKey) == 16
    assert (
        FlowKey.ip_a.offset,
        FlowKey.ip_b.offset,
        FlowKey.port_a.offset,
        FlowKey.port_b.offset,
        FlowKey.proto.offset,
        FlowKey.pad.offset,
    ) == (0, 4, 8, 10, 12, 13)

    assert ctypes.sizeof(VerdictEntry) == 16
    assert (VerdictEntry.action.offset, VerdictEntry.pad.offset, VerdictEntry.expiry_ns.offset) == (0, 1, 8)

    assert ctypes.sizeof(CfgEntry) == 16
    assert (
        CfgEntry.lan_ifindex.offset,
        CfgEntry.shed.offset,
        CfgEntry.debug.offset,
        CfgEntry.tier0_enabled.offset,
        CfgEntry.pad.offset,
        CfgEntry.tier0_rate.offset,
        CfgEntry.tier0_capacity.offset,
    ) == (0, 4, 5, 6, 7, 8, 12)

    assert ctypes.sizeof(StatsEntry) == 72
    assert (
        StatsEntry.pkts_seen.offset,
        StatsEntry.pkts_bypassed.offset,
        StatsEntry.pkts_dropped_verdict.offset,
        StatsEntry.pkts_dropped_tier0.offset,
        StatsEntry.events_emitted.offset,
        StatsEntry.ringbuf_drop_failures.offset,
        StatsEntry.flow_insert_failures.offset,
        StatsEntry.ckpt_retry.offset,
        StatsEntry.ckpt_skipped_shed.offset,
    ) == (0, 8, 16, 24, 32, 40, 48, 56, 64)

    assert ctypes.sizeof(ev_cls) == 224
    assert (
        ev_cls.schema_version.offset,
        ev_cls.proto.offset,
        ev_cls.valid_len.offset,
        ev_cls.flags_seen.offset,
        ev_cls.checkpoint_idx.offset,
        ev_cls.ip_a.offset,
        ev_cls.ip_b.offset,
        ev_cls.port_a.offset,
        ev_cls.port_b.offset,
        ev_cls.initiator_ip.offset,
        ev_cls.initiator_port.offset,
        ev_cls.pad2.offset,
        ev_cls.total_pkts.offset,
        ev_cls.total_bytes.offset,
        ev_cls.pad3.offset,
        ev_cls.first_ts_ns.offset,
        ev_cls.last_ts_ns.offset,
        ev_cls.iat_ns.offset,
        ev_cls.sizes.offset,
        ev_cls.dirs.offset,
    ) == (0, 4, 5, 6, 7, 8, 12, 16, 18, 20, 24, 26, 28, 32, 36, 40, 48, 56, 176, 208)


def test_p11_item4_diagnostics_flags_systematic_skew_on_small_gaps(tmp_path):
    """SYNTHETIC SMOKE: Inject 1.5 ms constant skew on tiny (<100 us) gaps and verify diagnostics.json/.png."""
    import json

    sizes = [120, 80, 140, 64, 200, 64, 180, 64]
    dirs = [0, 1, 0, 1, 0, 1, 0, 1]
    # Positions 1, 3, 5 are tiny 40 us turnaround gaps; positions 2, 4, 6, 7 are 25 ms gaps
    kern_iats_ns = [40_000, 25_000_000, 50_000, 25_000_000, 30_000, 25_000_000, 25_000_000]
    # Inject +1.5 ms (1_500_000 ns) forwarding skew on the tiny 0->1 turnaround gaps
    pcap_iats_ns = [
        40_000 + 1_500_000,
        25_000_000,
        50_000 + 1_500_000,
        25_000_000,
        30_000 + 1_500_000,
        25_000_000,
        25_000_000,
    ]

    pf = {
        "ip_a": "10.0.1.10",
        "port_a": 51000,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": sizes,
        "dirs": dirs,
        "iat_ns": pcap_iats_ns,
        "valid_len": 8,
    }
    ke = {
        "ip_a": "10.0.1.10",
        "port_a": 51000,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 8,
        "checkpoint_idx": 1,
        "sizes": sizes,
        "dirs": dirs,
        "iat_ns": kern_iats_ns,
    }

    metrics = compare_flows([pf], [ke], early_n=8)
    # Pre-registered threshold MUST remain un-loosened (1500 us > 1000 us -> FAIL)
    assert metrics["passed"] is False
    assert metrics["size_exact_match_rate"] == 1.0
    assert metrics["dir_exact_match_rate"] == 1.0
    assert metrics["feature_vec_max_abs_diff"] > 0.15
    assert metrics["secondary_log_iat_max_diff_ge_100us"] < 0.01

    diag = metrics["diagnostics"]
    assert diag["first_packet_disagreement_count"] == 0
    assert "systematic skew on small gaps" in diag["flags"]
    assert diag["magnitude_bins"]["<100us"]["count"] == 3
    assert diag["magnitude_bins"]["<100us"]["log_feat_diff_max"] > 0.15
    assert diag["magnitude_bins"][">10ms"]["log_feat_diff_max"] < 0.01

    report_md = tmp_path / "report.md"
    write_equivalence_report(metrics, str(report_md), smoke_watermark=True)
    assert report_md.exists()
    md_txt = report_md.read_text(encoding="utf-8")
    assert "secondary metric added after seeing the VM result; the pre-registered pass/fail criterion is unchanged" in md_txt

    diag_json = tmp_path / "diagnostics.json"
    diag_png = tmp_path / "diagnostics.png"
    assert diag_json.exists()
    assert diag_png.exists() and diag_png.stat().st_size > 1000
    loaded_diag = json.loads(diag_json.read_text(encoding="utf-8"))
    assert "systematic skew on small gaps" in loaded_diag["flags"]


def _write_nano_pcap(path: str, records: list[tuple[int, bytes]]) -> None:
    """Write a nanosecond-resolution libpcap file (magic 0xa1b23c4d) so dpkt yields Decimal timestamps."""
    import struct

    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1))
        for ts_ns, frame in records:
            sec = ts_ns // 1_000_000_000
            nsec = ts_ns % 1_000_000_000
            f.write(struct.pack("<IIII", sec, nsec, len(frame), len(frame)))
            f.write(frame)


def _make_tcp_eth(
    src_ip: str,
    sport: int,
    dst_ip: str,
    dport: int,
    payload_len: int,
    seq: int = 1,
    ack: int = 1,
    flags: int = dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags, data=b"X" * payload_len)
    ip = dpkt.ip.IP(src=socket.inet_aton(src_ip), dst=socket.inet_aton(dst_ip), p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(data=ip))


def test_p15_multi_pcap_merge_nanosecond_and_tie_handling(tmp_path):
    """UNIT TEST (Prompt 15 Task 5b): multi-pcap nanosecond merge, tie stability, iface checks, and legacy path."""
    from ips.eval.equivalence import extract_raw_pcap_flows_from_pcaps, normalize_pcap_args

    lan_pcap = str(tmp_path / "lan_in.pcap")
    wan_pcap = str(tmp_path / "wan_in.pcap")
    legacy_pcap = str(tmp_path / "equiv_capture.pcap")

    t0 = 1_700_000_000_123_456_789  # exact nanosecond timestamp (Decimal in dpkt)
    # 4 payload packets: LAN at t0, WAN at t0+50us, LAN & WAN tie at t0+150us (stable sort -> LAN before WAN!)
    lan_recs = [
        (t0 - 1_000_000, _make_tcp_eth("10.0.1.11", 51001, "10.0.2.10", 8883, 0, seq=10, ack=0, flags=dpkt.tcp.TH_SYN)),
        (t0, _make_tcp_eth("10.0.1.11", 51001, "10.0.2.10", 8883, 180, seq=11, ack=21)),
        (t0 + 150_000, _make_tcp_eth("10.0.1.11", 51001, "10.0.2.10", 8883, 96, seq=191, ack=141)),
    ]
    wan_recs = [
        (t0 + 50_000, _make_tcp_eth("10.0.2.10", 8883, "10.0.1.11", 51001, 120, seq=21, ack=191)),
        (t0 + 150_000, _make_tcp_eth("10.0.2.10", 8883, "10.0.1.11", 51001, 64, seq=141, ack=287)),
    ]
    _write_nano_pcap(lan_pcap, lan_recs)
    _write_nano_pcap(wan_pcap, wan_recs)
    _write_nano_pcap(legacy_pcap, sorted(lan_recs + wan_recs, key=lambda r: r[0]))

    assert normalize_pcap_args([f"{lan_pcap},{wan_pcap}"]) == [lan_pcap, wan_pcap]
    flows, cap_info = extract_raw_pcap_flows_from_pcaps([lan_pcap, wan_pcap], early_n=4)
    assert len(flows) == 1
    f0 = flows[0]
    assert f0["sizes"] == [180, 120, 96, 64]
    assert f0["dirs"] == [0, 1, 0, 1]
    assert f0["ingress_ifaces"] == ["lan", "wan", "lan", "wan"]
    assert f0["timestamps_ns"] == [t0, t0 + 50_000, t0 + 150_000, t0 + 150_000]
    assert f0["iat_ns"] == [50_000, 100_000, 0]
    assert cap_info["per_interface_packet_counts"]["lan"]["payload_packets"] == 2
    assert cap_info["per_interface_packet_counts"]["wan"]["payload_packets"] == 2
    assert len(cap_info["pcap_provenance"]) == 2
    assert all(len(p["sha256"]) == 64 for p in cap_info["pcap_provenance"])

    ke = [
        {
            "ip_a": "10.0.1.11",
            "port_a": 51001,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "valid_len": 4,
            "checkpoint_idx": 0,
            "lan_ifindex": 7,
            "wan_ifindex": 8,
            "ingress_ifindexes": [7, 8, 7, 8],
            "first_ts_ns": 5_000_000_000,
            "last_ts_ns": 5_001_150_000,
            "sizes": [180, 120, 96, 64],
            "dirs": [0, 1, 0, 1],
            "iat_ns": [50_000, 100_000, 0],
        }
    ]
    metrics = compare_flows(flows, ke, early_n=4, lan_ifindex=7, wan_ifindex=8, capture_info=cap_info, capture_mode="ingress_both")
    assert metrics["passed"] is True
    assert metrics["interface_disagreements"] == 0
    assert metrics["diagnostics"]["interface_checks"]["checked_packets"] == 4

    # Single-pcap legacy path continues to work identically
    legacy_flows = extract_raw_pcap_flows(legacy_pcap, early_n=4)
    assert len(legacy_flows) == 1
    assert legacy_flows[0]["sizes"] == [180, 120, 96, 64]
    assert legacy_flows[0]["dirs"] == [0, 1, 0, 1]

    # Pre-registered >=40 offline flows gate rejects 1-flow run when min_flows=40
    m_min40 = compare_flows(flows, ke, early_n=4, min_flows=40)
    assert m_min40["passed"] is False
    assert any("offline_flows_below_target" in fl for fl in m_min40["diagnostics"]["flags"])


def test_p15_cross_iface_duplicate_segment_rule_vs_retransmit(tmp_path):
    """UNIT TEST (Prompt 15 Task 5b): drop cross-interface duplicate keeping XDP first-seen ingress; keep same-iface retransmit."""
    from ips.eval.equivalence import extract_raw_pcap_flows_from_pcaps

    lan_pcap = str(tmp_path / "lan_in.pcap")
    wan_pcap = str(tmp_path / "wan_in.pcap")
    t0 = 1_700_000_000_000_000_000

    # Pkt 1: LAN-sourced seg seq=100 appears on BOTH lan_in (t0+5us) and wan_in (t0+1us reflection) -> keep lan copy!
    # Pkt 2: Same-interface TCP retransmission of seq=200 on lan_in twice -> keep BOTH copies!
    # Pkt 3: WAN reply seq=500 on wan_in.
    lan_recs = [
        (t0 + 5_000, _make_tcp_eth("10.0.1.11", 52001, "10.0.2.10", 8883, 100, seq=100, ack=1)),
        (t0 + 20_000, _make_tcp_eth("10.0.1.11", 52001, "10.0.2.10", 8883, 150, seq=200, ack=1)),
        (t0 + 40_000, _make_tcp_eth("10.0.1.11", 52001, "10.0.2.10", 8883, 150, seq=200, ack=1)),
    ]
    wan_recs = [
        (t0 + 1_000, _make_tcp_eth("10.0.1.11", 52001, "10.0.2.10", 8883, 100, seq=100, ack=1)),
        (t0 + 60_000, _make_tcp_eth("10.0.2.10", 8883, "10.0.1.11", 52001, 80, seq=500, ack=350)),
    ]
    _write_nano_pcap(lan_pcap, lan_recs)
    _write_nano_pcap(wan_pcap, wan_recs)

    flows, cap_info = extract_raw_pcap_flows_from_pcaps([lan_pcap, wan_pcap], early_n=8)
    assert cap_info["cross_iface_duplicates_removed"] == 1
    assert cap_info["cross_iface_duplicate_examples"][0]["kept_iface"] == "lan"
    assert cap_info["cross_iface_duplicate_examples"][0]["dropped_iface"] == "wan"
    assert len(flows) == 1
    assert flows[0]["sizes"] == [100, 150, 150, 80]
    assert flows[0]["ingress_ifaces"] == ["lan", "lan", "lan", "wan"]
    assert flows[0]["timestamps_ns"][0] == t0 + 5_000


def test_p15_mismatch_forensics_reordering_missing_extra_and_non_iat_1p0(tmp_path):
    """UNIT TEST (Prompt 15 Task 3 & 5b): classify REORDERING/MISSING/EXTRA, one-sided flows, and trace 1.0 diff to dir slot."""
    import csv

    # Flow 1: deliberately REORDERED opposite-direction packets (slots 1 and 2 swapped) -> diff=1.0 on dir slot
    pf_reord = {
        "ip_a": "10.0.1.11",
        "port_a": 53001,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100, 220, 80, 90],
        "dirs": [0, 0, 1, 1],
        "timestamps_ns": [1000, 2000, 3000, 4000],
        "ingress_ifaces": ["lan", "lan", "wan", "wan"],
        "iat_ns": [1000, 1000, 1000],
        "valid_len": 4,
    }
    ke_reord = {
        "ip_a": "10.0.1.11",
        "port_a": 53001,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "last_ts_ns": 9_004_000,
        "sizes": [100, 80, 220, 90],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [1000, 1000, 1000],
    }

    # Flow 2: offline MISSING a packet (only 3 pkts in pcap vs 4 in kernel)
    pf_miss = {
        "ip_a": "10.0.1.11",
        "port_a": 53002,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100, 80, 90],
        "dirs": [0, 1, 1],
        "timestamps_ns": [1000, 2000, 4000],
        "ingress_ifaces": ["lan", "wan", "wan"],
        "iat_ns": [1000, 2000],
        "valid_len": 3,
    }
    ke_miss = {
        "ip_a": "10.0.1.11",
        "port_a": 53002,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "last_ts_ns": 9_004_000,
        "sizes": [100, 80, 220, 90],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [1000, 1000, 1000],
    }

    # Flow 3: offline has an EXTRA packet inserted before slot 2 (kernel pkts [100,80,220,90] appear in full pcap [100,55,80,220,90])
    pf_extra = {
        "ip_a": "10.0.1.11",
        "port_a": 53003,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100, 55, 80, 220, 90],
        "dirs": [0, 0, 1, 0, 1],
        "timestamps_ns": [1000, 1500, 2000, 3000, 4000],
        "ingress_ifaces": ["lan", "lan", "wan", "lan", "wan"],
        "iat_ns": [500, 500, 1000, 1000],
        "valid_len": 5,
    }
    ke_extra = {
        "ip_a": "10.0.1.11",
        "port_a": 53003,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "last_ts_ns": 9_004_000,
        "sizes": [100, 80, 220, 90],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [1000, 1000, 1000],
    }

    # Flow 4: exact match on sizes/dirs, but 5 ms (>1 ms) IAT outlier on wan->lan
    pf_ok = {
        "ip_a": "10.0.1.11",
        "port_a": 53004,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100, 80, 120, 60],
        "dirs": [0, 1, 0, 1],
        "timestamps_ns": [1_000_000, 6_050_000, 7_050_000, 8_050_000],
        "ingress_ifaces": ["lan", "wan", "lan", "wan"],
        "iat_ns": [5_050_000, 1_000_000, 1_000_000],
        "valid_len": 4,
    }
    ke_ok = {
        "ip_a": "10.0.1.11",
        "port_a": 53004,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "last_ts_ns": 9_002_050_000,
        "sizes": [100, 80, 120, 60],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [50_000, 1_000_000, 1_000_000],
    }

    # Flow 5 (kernel-only) and Flow 6 (pcap-only)
    ke_only = {
        "ip_a": "10.0.1.11",
        "port_a": 53005,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "valid_len": 4,
        "checkpoint_idx": 0,
        "first_ts_ns": 100,
        "last_ts_ns": 500,
        "sizes": [100, 80, 120, 60],
        "dirs": [0, 1, 0, 1],
        "iat_ns": [100, 100, 100],
    }
    pf_only = {
        "ip_a": "10.0.1.11",
        "port_a": 53006,
        "ip_b": "10.0.2.10",
        "port_b": 8883,
        "proto": "TCP",
        "sizes": [100, 80],
        "dirs": [0, 1],
        "timestamps_ns": [100, 200],
        "ingress_ifaces": ["lan", "wan"],
        "iat_ns": [100],
        "valid_len": 2,
    }

    metrics = compare_flows(
        [pf_reord, pf_miss, pf_extra, pf_ok, pf_only],
        [ke_reord, ke_miss, ke_extra, ke_ok, ke_only],
        early_n=4,
        capture_mode="ingress_both",
    )
    assert metrics["passed"] is False
    # Mismatched flows MUST NOT be dropped or hidden: 4 matched, only 1 exact match (25%)
    assert metrics["matched_flows"] == 4
    assert metrics["size_exact_match_rate"] == 0.25
    assert metrics["dir_exact_match_rate"] == 0.25
    assert metrics["feature_vec_max_abs_diff"] == pytest.approx(1.0, abs=1e-6)

    diag = metrics["diagnostics"]
    assert diag["size_dir_mismatch_count"] == 3
    assert diag["size_dir_mismatch_classifications"] == {"REORDERING": 1, "MISSING": 1, "EXTRA": 1}
    assert diag["max_feature_diff_explained_by_size_dir_mismatch"] is True
    assert diag["max_non_iat_diff_on_exact_match_flows"] == 0.0
    assert diag["worst_10_non_iat_feature_diffs"][0]["category"] == "direction"
    assert diag["worst_10_non_iat_feature_diffs"][0]["abs_diff"] == pytest.approx(1.0, abs=1e-6)
    assert diag["kernel_only_flow_count"] == 1
    assert diag["pcap_only_flow_count"] == 1
    assert diag["ordering_diagnostics"]["flows_with_reordering"] == 1
    assert diag["ordering_diagnostics"]["outliers_gt_1ms_count"] == 1
    assert diag["ordering_diagnostics"]["outliers_gt_1ms_by_iface_dir"] == {"wan:wan->lan": 1}

    report_md = tmp_path / "report.md"
    write_equivalence_report(metrics, str(report_md), smoke_watermark=True)
    mismatches_csv = tmp_path / "mismatches.csv"
    onesided_csv = tmp_path / "one_sided_flows.csv"
    assert mismatches_csv.exists() and onesided_csv.exists()
    with open(mismatches_csv, encoding="utf-8") as f:
        m_rows = list(csv.DictReader(f))
    assert len(m_rows) == 3
    assert {r["classification"] for r in m_rows} == {"REORDERING", "MISSING", "EXTRA"}
    with open(onesided_csv, encoding="utf-8") as f:
        o_rows = list(csv.DictReader(f))
    assert {r["side"] for r in o_rows} == {"kernel_only", "pcap_only"}
