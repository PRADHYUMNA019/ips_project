"""Connection reuse and expiry on the mock kernel, which mirrors ebpf/ips_engine.c (UNIT TEST, no kernel)."""

from __future__ import annotations

import pytest

from ips.engine.engine import MockBPFBackend
from ips.engine.schema import VERDICT_BYPASS, VERDICT_DROP, make_flow_key

SECOND = 1_000_000_000
SRC, DST = "10.0.1.4", "10.0.2.10"


def send(backend, now_ns, *, syn=False, flags=0, length=100, sport=40000):
    return backend.simulate_packet(SRC, sport, DST, 8883, "TCP", 0 if syn else length, 0, now_ns, flags, syn)


def run_to_checkpoint(backend, start_ns, n=4):
    events = [send(backend, start_ns + i * 1_000_000)[1] for i in range(n)]
    return events[-1]


def backend():
    return MockBPFBackend(early_n=16, checkpoints=[4, 8, 16])


def test_new_syn_on_a_used_tuple_starts_a_new_record():
    b = backend()
    first = run_to_checkpoint(b, SECOND)
    send(b, 2 * SECOND, syn=True, flags=0x02)
    second = run_to_checkpoint(b, 3 * SECOND)
    assert second["first_ts_ns"] != first["first_ts_ns"] and second["valid_len"] == 4


def test_idle_flow_is_restarted_and_older_timestamp_is_not():
    b = backend()
    first = run_to_checkpoint(b, SECOND)
    send(b, SECOND)  # older than the last packet
    assert b.flow_state[next(iter(b.flow_state))]["first_ts_ns"] == first["first_ts_ns"]
    assert run_to_checkpoint(b, 200 * SECOND)["first_ts_ns"] == 200 * SECOND


@pytest.mark.parametrize("action", [VERDICT_DROP, VERDICT_BYPASS])
def test_expired_verdict_no_longer_applies(action):
    b = backend()
    b.set_verdict(make_flow_key(SRC, 40000, DST, 8883, "TCP"), action, 2 * SECOND)
    assert send(b, 3 * SECOND)[0] == "XDP_PASS"


def test_verdict_does_not_reach_another_source_port():
    b = backend()
    b.set_verdict(make_flow_key(SRC, 40000, DST, 8883, "TCP"), VERDICT_DROP, 60 * SECOND)
    assert send(b, SECOND, sport=40001)[0] == "XDP_PASS"


def test_drop_still_applies_to_a_new_syn_within_its_lifetime():
    """Current and intended: a SYN must not clear a DROP, or a blocked sender could unblock itself."""
    b = backend()
    b.set_verdict(make_flow_key(SRC, 40000, DST, 8883, "TCP"), VERDICT_DROP, 60 * SECOND)
    assert send(b, SECOND, syn=True, flags=0x02)[0] == "XDP_DROP"


@pytest.mark.xfail(strict=True, reason="known gap: docs/patches/bypass_reuse_fix.patch is not applied")
def test_new_connection_is_inspected_again_after_a_bypass():
    b = backend()
    b.set_verdict(make_flow_key(SRC, 40000, DST, 8883, "TCP"), VERDICT_BYPASS, 300 * SECOND)
    assert send(b, SECOND, syn=True, flags=0x02)[0] == "XDP_PASS"
    assert run_to_checkpoint(b, 2 * SECOND) is not None
