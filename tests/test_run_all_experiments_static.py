"""UNIT TEST — P16: static + dry-run checks for scripts/run_all_experiments.sh.

Regression guard for the bugs found by reading the Windows-authored script (never executed on Linux):
  * attack scripts were invoked with --target-ip/--target-port but only accept --target/--port;
  * the benign fleet ran in the host namespace (traffic never crossed the gateway);
  * E3/E5/E8 never started the engine, so there was nothing to measure;
  * E7 (synthetic) was counted as a live phase.
These tests do not need Linux, root or network namespaces.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "run_all_experiments.sh"


def _logical_lines(text: str) -> list[str]:
    out: list[str] = []
    acc = ""
    for raw in text.splitlines():
        s = raw.strip()
        if not acc and s.startswith("#"):
            continue
        if s.endswith("\\"):
            acc += s[:-1] + " "
        else:
            out.append(acc + s)
            acc = ""
    return out


def _declared_flags(py_file: Path) -> set[str]:
    return set(re.findall(r"add_argument\(\s*\"(--[a-z0-9-]+)\"", py_file.read_text(encoding="utf-8")))


def _flags_on(lines: list[str], needle: str) -> list[tuple[str, set[str]]]:
    res = []
    for ln in lines:
        if needle in ln and "pkill" not in ln:
            res.append((ln, set(re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", ln))))
    return res


def test_attack_invocations_use_only_declared_flags_and_run_in_attacker_ns():
    lines = _logical_lines(SCRIPT.read_text(encoding="utf-8"))
    attack_lines = _flags_on(lines, "traffic/attacks/")
    assert attack_lines, "E3 must invoke the attack scripts"
    allowed = set()
    for fam in ("a1_flood", "a2_slowloris", "a3_c2_beacon", "a4_exfiltration", "a5_bruteforce"):
        allowed |= _declared_flags(REPO / "traffic" / "attacks" / f"{fam}.py")
    for ln, flags in attack_lines:
        assert "ip netns exec attacker" in ln, f"attack must start in the attacker namespace: {ln}"
        assert flags <= allowed, f"unknown attack flags {flags - allowed} in: {ln}"
    text = SCRIPT.read_text(encoding="utf-8")
    assert "--target-ip" not in text and "--target-port" not in text


def test_generator_and_engine_flags_exist_and_generator_is_namespaced():
    lines = _logical_lines(SCRIPT.read_text(encoding="utf-8"))
    gen_flags = _declared_flags(REPO / "traffic" / "benign_iot_generator.py")
    gen_lines = _flags_on(lines, "benign_iot_generator.py")
    assert gen_lines
    for ln, flags in gen_lines:
        assert "ip netns exec" in ln, f"generator must run inside a device namespace: {ln}"
        assert flags - {"--device-from-config"} <= gen_flags and "--device-from-config" in gen_flags, ln
    eng_flags = _declared_flags(REPO / "ips" / "engine" / "engine.py")
    eng_lines = [(ln, f) for ln, f in _flags_on(lines, "ips.engine") if "python3 -m ips.engine" in ln]
    assert eng_lines
    for ln, _ in eng_lines:
        # Only flags AFTER "ips.engine" belong to the engine (systemd-run/ip-netns flags come before it).
        engine_part = ln.split("python3 -m ips.engine", 1)[1]
        flags = set(re.findall(r"(?<![\w-])(--[a-z][a-z0-9-]*)", engine_part))
        assert flags <= eng_flags, f"unknown engine flags {flags - eng_flags} in: {ln}"


def test_e3_e5_e8_start_the_engine_and_e7_is_labelled_synthetic():
    text = SCRIPT.read_text(encoding="utf-8")

    def body(name: str) -> str:
        m = re.search(rf"^{name}\(\) \{{\n(.*?)^\}}\n", text, flags=re.S | re.M)
        assert m, f"{name} not found"
        return m.group(1)

    assert "engine_start" in body("phase_E2") and "engine_start" in body("phase_E3")
    assert "engine_start" in body("phase_E5") and "iperf3_attached.json" in body("phase_E5")
    assert "ips.engine" in body("phase_E8") and "systemd-run" in body("phase_E8")
    assert "engine_start" in body("phase_E6") and "fleet_start" in body("phase_E6")
    assert re.search(r'run_phase "E7_drift_SYNTHETIC" \d+ phase_E7 1 ', text), "E7 must be flagged synthetic=1"


def test_no_blanket_error_swallowing_in_artifact_phases():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "FAIL(missing-artifacts)" in text, "phases must fail when expected artifacts are missing"
    # The only allowed `|| true` after a measured command is the E1 equivalence verdict (documented in the script).
    m = re.search(r"^phase_E3\(\) \{\n(.*?)^\}\n", text, flags=re.S | re.M)
    assert m and "|| true" not in m.group(1)


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("bash") is None or shutil.which("python3") is None, reason="needs bash + python3 (Linux/macOS)"
)
def test_dry_run_executes_all_phases_without_touching_the_system(tmp_path: Path):
    env = dict(os.environ, DRY_RUN="1", EXPERIMENT_OUT_DIR=str(tmp_path / "exp"))
    res = subprocess.run(["bash", str(SCRIPT), "--quick"], cwd=REPO, env=env, capture_output=True, text=True, timeout=120)
    assert res.returncode == 0, res.stderr[-2000:]
    manifest = json.loads((tmp_path / "exp" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["dry_run"] is True
    assert set(manifest["phases"]) == {
        "E1_equiv_3x",
        "E2_benign_live",
        "E3_attacks_a1_a5",
        "E4_inline_correctness",
        "E5_perf_generic_xdp",
        "E6_netem_live",
        "E7_drift_SYNTHETIC",
        "E8_cgroups_S_M_L",
    }
    assert manifest["phases"]["E7_drift_SYNTHETIC"].get("synthetic") is True
    attack_log = (tmp_path / "exp" / "E3" / "a1_flood_attack.log").read_text(encoding="utf-8")
    assert "--target 10.0.2.10" in attack_log and "ip netns exec attacker" in attack_log
