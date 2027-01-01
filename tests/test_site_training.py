"""Site features match the engine's, and the pass rule needs both low false alarms and detection."""

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from evaluate_site_model import meets_criterion  # noqa: E402

from ips.eval.site import event_vector, read_flows  # noqa: E402

EVENT = {
    "initiator_ip": "10.0.1.10", "initiator_port": 5000, "first_ts_ns": 7, "checkpoint_idx": 0, "valid_len": 4,
    "sizes": [1448, 85, 1448, 1011], "dirs": [0, 0, 1, 1], "iat_ns": [3945, 87168485, 5761],
}  # fmt: skip


def test_read_flows_groups_checkpoints_and_filters_addresses(tmp_path):
    later = {**EVENT, "checkpoint_idx": 1, "valid_len": 8, "sizes": EVENT["sizes"] * 2, "dirs": EVENT["dirs"] * 2, "iat_ns": [1] * 7}
    attacker = {**EVENT, "initiator_ip": "10.0.1.4"}
    short = {**EVENT, "initiator_port": 5001, "checkpoint_idx": 1}
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in (EVENT, later, attacker, short)))
    flows = list(read_flows([path], exclude_ip="10.0.1.4").values())
    assert [sorted(f) for f in flows] == [[4, 8]]
    assert np.array_equal(flows[0][4], event_vector(EVENT, 4)) and flows[0][8].shape == (32,)
    assert list(read_flows([path], initiator_ip="10.0.1.4").values())[0][4].shape == (20,)


def group(rate, total=100):
    return {"rate": rate, "total": total}


def test_pass_rule():
    assert meets_criterion({"benign_test": group(0.05), "attack_a": group(0.8)})
    assert not meets_criterion({"benign_test": group(0.06), "attack_a": group(1.0)})
    assert not meets_criterion({"benign_test": group(0.0), "attack_a": group(1.0), "attack_b": group(0.79)})
    assert meets_criterion({"benign_test": group(0.0), "attack_a": group(0.9), "attack_tiny": group(0.0, 3)})
    assert not meets_criterion({"benign_test": group(0.0)})


def test_small_sample_keeps_equal_and_drops_front_loaded():
    from check_site_captures import sample_report
    from train_site_model import set_thresholds

    scores = np.linspace(0.0, 1.0, 3300)
    info = {"tau_front_1e3": 9.0}  # a value inherited from the base manifest
    set_thresholds(info, scores, 8, allow_evt=False)
    assert "tau_equal_1e3" in info and "tau_front_1e3" not in info
    assert info["tau_front_1e3_method"].startswith("unsupported")
    assert sample_report({4: 3300, 8: 3300, 16: 3300})[1]
    assert not sample_report({4: 3300, 8: 3300, 16: 2000})[1]
