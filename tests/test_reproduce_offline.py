"""Unit test for ips/reproduce_offline.py on synthetic smoke fixture (Prompt 13 C1)."""

from __future__ import annotations

from pathlib import Path

from ips.reproduce_offline import run_reproduction


def test_reproduce_offline_smoke(tmp_path: Path) -> None:
    res = run_reproduction(smoke=True, data_dir=tmp_path, out_dir=tmp_path / "out", n_boot=20)
    assert res["boot_rows"] >= 6
    for fn in (
        "bootstrap_cis.csv",
        "loco_cv.csv",
        "quantization_calibration_rr.csv",
        "ablations_6way.csv",
        "cross_domain_final.csv",
        "windows_cpu_cost.json",
    ):
        assert (tmp_path / "out" / fn).exists(), f"Missing {fn}"
