"""Unit tests for Prompt 13 C3: RFC1918 guard, analyze_linux_results, and fill_numbers synthetic refusal."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from paper.fill_numbers import load_linux_results_keys
from scripts.analyze_linux_results import analyze_dir, wilson_ci
from traffic.attacks._safety_guard import assert_isolated_target


def test_rfc1918_attack_destination_guard() -> None:
    for ok_ip in ("10.0.2.10", "10.0.1.4", "127.0.0.1", "192.168.1.50", "172.16.0.5"):
        assert_isolated_target(ok_ip)
    for bad_ip in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "example.com", "203.0.113.10"):
        with pytest.raises(ValueError):
            assert_isolated_target(bad_ip)


def test_wilson_ci_bounds() -> None:
    lo, hi = wilson_ci(8, 10)
    assert 0.45 < lo < 0.80 < hi < 0.98
    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_analyze_and_fill_refuses_synthetic_manifest(tmp_path: Path) -> None:
    smoke_dir = tmp_path / "smoke_linux_run"
    smoke_dir.mkdir()
    (smoke_dir / "manifest.json").write_text(
        json.dumps(
            {
                "synthetic": True,
                "git_sha": "smoke00",
                "kernel": "Linux fake",
                "xdp_mode": "generic",
                "phases": {"E1": {"status": "PASS", "elapsed_s": 1}},
            }
        ),
        encoding="utf-8",
    )
    out_j = smoke_dir / "results_linux.json"
    summ = analyze_dir(smoke_dir, out_json=out_j)
    assert summ["synthetic"] is True
    assert (smoke_dir / "SUMMARY.md").exists()
    assert summ["paper_keys"] == {}

    # fill_numbers MUST refuse synthetic=true!
    with pytest.raises(ValueError, match="synthetic=true"):
        load_linux_results_keys(smoke_dir)
    with pytest.raises(ValueError, match="synthetic=true"):
        load_linux_results_keys(out_j)

    # Non-synthetic mock fixture allowed
    real_mock = tmp_path / "real_mock"
    real_mock.mkdir()
    (real_mock / "manifest.json").write_text(
        json.dumps(
            {
                "synthetic": False,
                "git_sha": "abc1234",
                "kernel": "Linux 7.0",
                "xdp_mode": "generic",
                "phases": {"E1": {"status": "PASS", "elapsed_s": 10}},
            }
        ),
        encoding="utf-8",
    )
    out_real = real_mock / "results_linux.json"
    analyze_dir(real_mock, out_json=out_real)
    keys = load_linux_results_keys(real_mock)
    assert "pending_v2_status" in keys
