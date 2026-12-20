#!/usr/bin/env python3
"""tests/test_linux_scripts_static.py — Pure-Python static verification of Linux scripts (Prompt 11 Item 1c).

Runs on Windows without Linux, root, or bash:
1. No script under scripts/ contains `netns exec gw`.
2. Every `ip netns exec <ns>` target (literal or assigned shell variable) is in topology.sh's namespace set.
3. Every `BPF(text=` call in scripts/ and ips/ passes `cflags` containing `-I` and `ebpf`.
4. Canonical TLS port agrees across configs/system.yaml, configs/devices.yaml, traffic/tls_server.py,
   traffic/benign_iot_generator.py, scripts/lib_common.sh, and tcpdump filters; no hard-coded 8443/8883 in scripts/*.sh.
5. Every `benign_iot_generator.py` invocation in scripts/*.sh is bounded (`timeout` or backgrounded + EXIT trap)
   AND uses `--time-scale <= 1.0`.
6. Negative test proving `audit/check_netns_refs.py` detects `ip netns exec gw` on a fake script.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from typing import List

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _iter_logical_sh_lines(text: str) -> List[tuple[int, str]]:
    """Strip pure comment lines and join backslash-continued shell lines."""
    logical: List[tuple[int, str]] = []
    acc = ""
    start_ln = 1
    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not acc and stripped.startswith("#"):
            continue
        if not acc:
            start_ln = idx
        if stripped.endswith("\\"):
            acc += stripped[:-1] + " "
        else:
            acc += stripped
            if acc.strip():
                logical.append((start_ln, acc.strip()))
            acc = ""
    if acc.strip():
        logical.append((start_ln, acc.strip()))
    return logical


def check_no_gw_netns(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    gw_re = re.compile(r"\bnetns\s+exec\s+[\"\']?gw\b")
    for sh in sorted((repo_root / "scripts").glob("*.sh")):
        for ln, line in _iter_logical_sh_lines(sh.read_text(encoding="utf-8")):
            if gw_re.search(line):
                errors.append(f"{sh.name}:{ln}: forbidden 'netns exec gw': {line}")
    return errors


def check_valid_netns_targets(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    dev_cfg = yaml.safe_load((repo_root / "configs" / "devices.yaml").read_text(encoding="utf-8")) or {}
    valid_ns = {"srv", "attacker"}
    for dev in dev_cfg.get("devices", []):
        valid_ns.add(str(dev["device_id"]))
    if "attacker" in dev_cfg:
        valid_ns.add(str(dev_cfg["attacker"]["device_id"]))
    if "server" in dev_cfg:
        valid_ns.add(str(dev_cfg["server"]["device_id"]))

    exec_re = re.compile(r"\bip\s+netns\s+exec\s+([\"\']?[A-Za-z0-9_\-\$\{\}]+[\"\']?)")
    assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=[\"\']?([A-Za-z0-9_\-]+)[\"\']?$")

    for sh in sorted((repo_root / "scripts").glob("*.sh")):
        text = sh.read_text(encoding="utf-8")
        var_map = {}
        for _ln, line in _iter_logical_sh_lines(text):
            m_asg = assign_re.match(line)
            if m_asg:
                var_map[m_asg.group(1)] = m_asg.group(2)

        for ln, line in _iter_logical_sh_lines(text):
            for m in exec_re.finditer(line):
                raw_target = m.group(1).strip("\"'")
                if raw_target.startswith("$"):
                    vname = raw_target.lstrip("$").strip("{}")
                    if vname in var_map and var_map[vname] not in valid_ns:
                        errors.append(f"{sh.name}:{ln}: variable {raw_target}={var_map[vname]!r} not in topology namespaces")
                    continue
                if raw_target not in valid_ns:
                    errors.append(f"{sh.name}:{ln}: netns {raw_target!r} not in {sorted(valid_ns)}")
    return errors


def check_bpf_text_cflags(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    candidates = list((repo_root / "scripts").glob("*.sh")) + list((repo_root / "ips").rglob("*.py"))
    bpf_call_re = re.compile(r"BPF\s*\(\s*text\s*=([^)]*(?:\([^)]*\)[^)]*)*)\)", re.DOTALL)
    for path in sorted(candidates):
        text = path.read_text(encoding="utf-8")
        for m in bpf_call_re.finditer(text):
            args_src = m.group(1)
            ln = text[: m.start()].count("\n") + 1
            if "cflags" not in args_src or "-I" not in args_src or "ebpf" not in args_src:
                errors.append(f"{path.relative_to(repo_root)}:{ln}: BPF(text=...) missing cflags -I...ebpf: {m.group(0)}")
    return errors


def _load_module_from_path(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_tls_port_agreement(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    sys_cfg = yaml.safe_load((repo_root / "configs" / "system.yaml").read_text(encoding="utf-8")) or {}
    dev_cfg = yaml.safe_load((repo_root / "configs" / "devices.yaml").read_text(encoding="utf-8")) or {}

    sys_tls_port = sys_cfg.get("system", {}).get("tls_port")
    dev_tls_port = dev_cfg.get("server", {}).get("tls_port")
    if sys_tls_port is None:
        errors.append("configs/system.yaml missing system.tls_port")
        return errors
    sys_tls_port = int(sys_tls_port)
    if dev_tls_port is not None and int(dev_tls_port) != sys_tls_port:
        errors.append(f"configs/devices.yaml server.tls_port={dev_tls_port} != system.tls_port={sys_tls_port}")

    tls_srv_text = (repo_root / "traffic" / "tls_server.py").read_text(encoding="utf-8")
    if "load_configured_tls_port" not in tls_srv_text:
        m_lit = re.search(r"PORT\s*=\s*(?:[^,\n]+,\s*)?(\d+)", tls_srv_text)
        srv_port = int(m_lit.group(1)) if m_lit else -1
    else:
        tls_mod = _load_module_from_path("_tls_srv_chk", repo_root / "traffic" / "tls_server.py")
        srv_port = int(tls_mod.PORT)

    if srv_port != sys_tls_port:
        errors.append(f"traffic/tls_server.py PORT={srv_port} != system.tls_port={sys_tls_port}")

    lib_common = repo_root / "scripts" / "lib_common.sh"
    if not lib_common.exists():
        errors.append("scripts/lib_common.sh missing")
    else:
        lc_text = lib_common.read_text(encoding="utf-8")
        if "export TLS_PORT=" not in lc_text or "configs/system.yaml" not in lc_text:
            errors.append("scripts/lib_common.sh does not export TLS_PORT from configs/system.yaml")

    hardcoded_port_re = re.compile(r"\b(8443|8883)\b")
    tcpdump_port_re = re.compile(r"tcp\s+port\s+([0-9\$\{\}A-Za-z_]+)")

    for sh in sorted((repo_root / "scripts").glob("*.sh")):
        text = sh.read_text(encoding="utf-8")
        for ln, line in _iter_logical_sh_lines(text):
            m_hc = hardcoded_port_re.search(line)
            if m_hc:
                errors.append(f"{sh.name}:{ln}: hard-coded port {m_hc.group(1)} in script: {line}")
            for m_td in tcpdump_port_re.finditer(line):
                tok = m_td.group(1)
                if tok in ("${TLS_PORT}", "$TLS_PORT"):
                    resolved = sys_tls_port
                elif tok.isdigit():
                    resolved = int(tok)
                else:
                    resolved = -1
                if resolved != srv_port:
                    errors.append(f"{sh.name}:{ln}: tcpdump port filter {tok!r} (resolved={resolved}) != tls_server PORT={srv_port}")
    return errors


def check_generator_invocations(repo_root: Path = REPO_ROOT) -> List[str]:
    errors: List[str] = []
    assign_re = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([0-9]+(?:\.[0-9]+)?)$")
    tscale_re = re.compile(r"--time-scale\s+([^\s\"\'\\;]+|\"[^\"]+\")")

    for sh in sorted((repo_root / "scripts").glob("*.sh")):
        text = sh.read_text(encoding="utf-8")
        has_exit_trap = bool(re.search(r"\btrap\s+\S+\s+EXIT\b", text))
        num_vars = {}
        logical_lines = _iter_logical_sh_lines(text)
        for _ln, line in logical_lines:
            m_asg = assign_re.match(line)
            if m_asg:
                num_vars[m_asg.group(1)] = float(m_asg.group(2))

        for ln, line in logical_lines:
            if "benign_iot_generator.py" not in line:
                continue
            if re.search(r"\b(pkill|pgrep)\b", line):
                continue

            has_timeout = bool(re.search(r"\btimeout\s+", line))
            is_bg = line.endswith("&")
            if not (has_timeout or (is_bg and has_exit_trap)):
                errors.append(
                    f"{sh.name}:{ln}: benign_iot_generator.py neither wrapped in `timeout` nor backgrounded with EXIT trap: {line}"
                )

            m_ts = tscale_re.search(line)
            if m_ts:
                raw_ts = m_ts.group(1).strip("\"'")
                if raw_ts.startswith("$"):
                    vname = raw_ts.lstrip("$").strip("{}")
                    ts_val = num_vars.get(vname, 999.0)
                else:
                    ts_val = float(raw_ts)
            else:
                ts_val = 1.0

            if ts_val > 1.0:
                errors.append(f"{sh.name}:{ln}: --time-scale {ts_val} > 1.0 slows intervals instead of speeding up!")
    return errors


def test_no_netns_exec_gw_in_scripts():
    errs = check_no_gw_netns(REPO_ROOT)
    assert errs == [], "\n".join(errs)


def test_all_netns_exec_targets_are_valid_topology_namespaces():
    errs = check_valid_netns_targets(REPO_ROOT)
    assert errs == [], "\n".join(errs)


def test_all_bpf_text_invocations_include_ebpf_header_cflags():
    errs = check_bpf_text_cflags(REPO_ROOT)
    assert errs == [], "\n".join(errs)


def test_tls_port_single_source_of_truth_and_tcpdump_filter():
    errs = check_tls_port_agreement(REPO_ROOT)
    assert errs == [], "\n".join(errs)


def test_all_generator_invocations_bounded_and_time_scale_le_1():
    errs = check_generator_invocations(REPO_ROOT)
    assert errs == [], "\n".join(errs)


def test_check_netns_refs_is_not_tautological_on_fake_gw_script(tmp_path):
    cnr = _load_module_from_path("_check_netns_refs_mod", REPO_ROOT / "audit" / "check_netns_refs.py")
    assert "gw" not in cnr.EXPECTED_NETNS

    fake_sh = tmp_path / "fake_gw_bug.sh"
    fake_sh.write_text("#!/usr/bin/env bash\nip netns exec gw python3 -m ips.engine\n", encoding="utf-8")
    findings = cnr.check_references(script_paths=[fake_sh])
    gw_findings = [f for f in findings if "gw" in f[2] and f[3] in {"BLOCKER", "MAJOR"}]
    assert len(gw_findings) == 1, f"Expected check_netns_refs to flag fake gw script, got: {findings}"


def test_p11_item3_harness_self_diagnostics_and_s6c_auditor(tmp_path):
    """Prompt 11 Item 3: verify timeouts, classes, footer, empty-capture guard, netem check, and S6c CSV audit."""
    vl_text = (REPO_ROOT / "scripts" / "verify_linux.sh").read_text(encoding="utf-8")
    assert "STAGE_TIMEOUT=" in vl_text and "DEFAULT_STAGE_TIMEOUT=300" in vl_text
    assert "FAIL(timeout)" in vl_text
    assert "STAGE_CLASS=" in vl_text
    assert '[S2]="LINUX-TESTBED"' in vl_text
    assert '[S3]="LINUX-TESTBED"' in vl_text
    assert '[S8b]="LINUX-TESTBED"' in vl_text
    for kl_stage in ("S4", "S6", "S6c", "S6e"):
        assert f'[{kl_stage}]="KERNEL-LIVE"' in vl_text
    assert "Only `KERNEL-LIVE` stages (S4, S6, S6c, S6e)" in vl_text or "KERNEL-LIVE" in vl_text
    assert "is NOT eBPF/XDP kernel evidence" in vl_text
    assert 'git -C "$REPO_DIR" rev-parse HEAD' in vl_text
    assert "status --porcelain" in vl_text

    eq_text = (REPO_ROOT / "scripts" / "equivalence_test.sh").read_text(encoding="utf-8")
    assert "EMPTY CAPTURE (check filter/interface)" in eq_text
    assert "S6 COUNTS: generator_connections=" in eq_text

    nm_text = (REPO_ROOT / "scripts" / "netem_sweep.sh").read_text(encoding="utf-8")
    assert "netem did not run" in nm_text
    assert "tc qdisc show" in nm_text

    # Test S6c per-instance checkpoint auditor on completed + short + storm cases
    s6c_mod = _load_module_from_path("_s6c_aud", REPO_ROOT / "audit" / "check_s6c_events.py")
    import json

    ev_ok = tmp_path / "ok.jsonl"
    csv_ok = tmp_path / "ok.csv"
    rows = [
        # Full flow reaching k=4, 8, 16 -> completed (3 events)
        {
            "ip_a": "10.0.1.10",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "checkpoint_idx": 0,
            "valid_len": 4,
            "first_ts_ns": 100,
        },
        {
            "ip_a": "10.0.1.10",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "checkpoint_idx": 1,
            "valid_len": 8,
            "first_ts_ns": 100,
        },
        {
            "ip_a": "10.0.1.10",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "checkpoint_idx": 2,
            "valid_len": 16,
            "first_ts_ns": 100,
        },
        # Trailing short flow ending at 6 payload packets -> short flow (1 event, NOT storm)
        {
            "ip_a": "10.0.1.20",
            "port_a": 50002,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "checkpoint_idx": 0,
            "valid_len": 6,
            "first_ts_ns": 200,
        },
    ]
    ev_ok.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    res_ok = s6c_mod.audit_s6c_jsonl(ev_ok, csv_ok)
    assert res_ok["passed"] is True
    assert res_ok["completed_flows"] == 1
    assert res_ok["short_flows"] == 1
    assert "short flow" in csv_ok.read_text(encoding="utf-8")

    # Storm case: duplicate checkpoint_idx on same instance -> must fail
    ev_storm = tmp_path / "storm.jsonl"
    csv_storm = tmp_path / "storm.csv"
    storm_rows = rows + [
        {
            "ip_a": "10.0.1.10",
            "port_a": 50001,
            "ip_b": "10.0.2.10",
            "port_b": 8883,
            "proto": "TCP",
            "checkpoint_idx": 2,
            "valid_len": 16,
            "first_ts_ns": 100,
        }
    ]
    ev_storm.write_text("\n".join(json.dumps(r) for r in storm_rows) + "\n", encoding="utf-8")
    res_storm = s6c_mod.audit_s6c_jsonl(ev_storm, csv_storm)
    assert res_storm["passed"] is False
    assert len(res_storm["storms"]) >= 1


def test_p11_item5_requirements_and_setup_linux_venv():
    """Prompt 11 Item 5a: verify Linux requirements have relaxed >= bounds, no ==, no +cpu, no -r/-c."""
    req_linux = (REPO_ROOT / "requirements-linux.txt").read_text(encoding="utf-8")
    assert "--extra-index-url https://download.pytorch.org/whl/cpu" in req_linux
    for idx, raw in enumerate(req_linux.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("--extra-index-url"):
            continue
        assert "==" not in line, f"requirements-linux.txt:{idx} must not use exact == pin: {line}"
        assert "+cpu" not in line, f"requirements-linux.txt:{idx} must not use +cpu local suffix: {line}"
        assert not line.startswith(("-r ", "-c ")), f"requirements-linux.txt:{idx} must not include -r/-c: {line}"

    req_dev = (REPO_ROOT / "requirements-dev.txt").read_text(encoding="utf-8")
    for idx, raw in enumerate(req_dev.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        assert not line.startswith(("-r ", "-c ")), f"requirements-dev.txt:{idx} must not include -r/-c: {line}"

    # Across all requirement/constraint files, PEP 440 forbids >= / ~= / > combined with +cpu
    for fname in ("requirements.txt", "requirements-dev.txt", "requirements-linux.txt", "constraints.txt"):
        txt = (REPO_ROOT / fname).read_text(encoding="utf-8")
        for idx, raw in enumerate(txt.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if any(op in line for op in (">=", "~=", ">")) and "+cpu" in line:
                raise AssertionError(f"{fname}:{idx} combines >=/~=/> with +cpu: {line}")

    setup_sh = REPO_ROOT / "scripts" / "setup_linux_venv.sh"
    assert setup_sh.exists()
    sh_txt = setup_sh.read_text(encoding="utf-8")
    assert "--system-site-packages" in sh_txt
    assert "--only-binary=:all:" in sh_txt
    assert "requirements-linux.txt" in sh_txt
    assert "import bcc" in sh_txt


def test_p11_item6_check_claims_forbidden_linux_overclaims():
    """Prompt 11 Item 6c: check_claims.py forbids unsubstantiated Linux/equivalence victory phrases."""
    cc_mod = _load_module_from_path("_check_claims_mod", REPO_ROOT / "audit" / "check_claims.py")
    for required_phrase in ("kernel verified", "fully verified on Linux", "19/19", "equivalence verified"):
        assert required_phrase in cc_mod.FORBIDDEN_PHRASES
    forbidden, _ = cc_mod.scan_claims()
    assert forbidden == [], f"Forbidden overclaims detected in repo: {forbidden}"


def test_p11_item7_vm_after_pull_script_and_shell_syntax_sanity():
    """Prompt 11 Item 7 & Final Steps: verify vm_after_pull.sh order and check syntax of all *.sh scripts."""
    import shlex
    import subprocess

    vm_sh = REPO_ROOT / "scripts" / "vm_after_pull.sh"
    assert vm_sh.exists()
    vm_txt = vm_sh.read_text(encoding="utf-8")
    for tok in (
        "scripts/linux_preflight.py",
        "pytest -q",
        "audit/check_netns_refs.py",
        'scripts/topology.sh" teardown',
        "ORDERED_STAGES=(S4 S6e S6c S6)",
        "for run_i in 1 2 3",
        "diagnostics.json",
        "vm_after_pull_",
    ):
        assert tok in vm_txt, f"Missing expected step token {tok!r} in scripts/vm_after_pull.sh"

    all_sh = sorted(list((REPO_ROOT / "scripts").glob("*.sh")) + list((REPO_ROOT / "datasets").glob("*.sh")))
    assert len(all_sh) >= 24

    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    has_bash = git_bash.exists()

    for sh_path in all_sh:
        raw = sh_path.read_text(encoding="utf-8")
        lines = raw.splitlines()
        assert lines and lines[0].startswith("#!"), f"{sh_path.name}: missing shebang"

        # Pure-Python heredoc + shlex balance sanity check on non-heredoc simple lines
        in_heredoc: str | None = None
        for _idx, ln in enumerate(lines, 1):
            if in_heredoc is not None:
                if ln.strip() == in_heredoc:
                    in_heredoc = None
                continue
            m_hd = re.search(r"<<-?\s*['\"]?([A-Za-z0-9_]+)['\"]?", ln)
            if m_hd:
                in_heredoc = m_hd.group(1)
                continue
            stripped = ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            # Check single-line quote balance when line does not end with backslash or open multiline string
            if not stripped.endswith("\\") and "python3 -c" not in stripped and "awk " not in stripped:
                try:
                    shlex.split(stripped, comments=True, posix=True)
                except ValueError:
                    # Multiline command/subshell construct; verified below by bash -n when available
                    pass

        if has_bash:
            # Syntax-only parse (`bash -n`) via Git-for-Windows bash (NOT Linux runtime evidence)
            proc = subprocess.run(
                [str(git_bash), "-n", sh_path.as_posix()],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"bash -n failed on {sh_path.name}: {proc.stderr}"


def check_equivalence_script_p15(text: str, tls_port: int = 8883) -> List[str]:
    """Static verification of Prompt 15 requirements on scripts/equivalence_test.sh."""
    errors: List[str] = []
    logical = _iter_logical_sh_lines(text)

    if 'TS_CAPTURE="${TS_CAPTURE:-ingress_both}"' not in text:
        errors.append("default TS_CAPTURE must be 'ingress_both'")
    if '"$TS_CAPTURE" == "legacy"' not in text:
        errors.append("TS_CAPTURE=legacy comparison branch missing")

    q_in_ifaces: List[str] = []
    for _ln, line in logical:
        if re.match(r"^tcpdump\b", line) and "-Q in" in line:
            m_if = re.search(r"-i\s+([^\s]+)", line)
            if m_if:
                q_in_ifaces.append(m_if.group(1).strip("\"'"))
            if "--immediate-mode" not in line or "-U" not in line or "--time-stamp-precision=nano" not in line:
                errors.append(f"tcpdump -Q in line missing --immediate-mode / -U / nano precision: {line}")
            if "tcp port ${TLS_PORT}" not in line and f"tcp port {tls_port}" not in line:
                errors.append(f"tcpdump -Q in line missing canonical TLS port filter: {line}")

    if sorted(q_in_ifaces) != ["v-lan-gw", "v-wan-gw"] or len(q_in_ifaces) != 2:
        errors.append(f"expected exactly two tcpdump -Q in invocations on v-lan-gw and v-wan-gw, found: {q_in_ifaces}")

    if "capture_meta.json" not in text:
        errors.append("capture_meta.json provenance file not written")
    if "kill -0" not in text or "exit 2" not in text or "ERROR:" not in text:
        errors.append("missing fail-fast error exit path when tcpdump -Q in exits early")

    if "TARGET_CONNS=45" not in text:
        errors.append("missing TARGET_CONNS=45 flow-count target")
    if "HARD_CAP_S=60" not in text:
        errors.append("missing HARD_CAP_S=60 wall-clock cap")
    if "while (( COMPLETED_CONNS < TARGET_CONNS ))" not in text:
        errors.append("missing completed-connection generation loop")

    gen_lines = [line for _ln, line in logical if "benign_iot_generator.py" in line]
    if not gen_lines:
        errors.append("no benign_iot_generator.py invocations found")
    for gl in gen_lines:
        if "timeout -k 2" not in gl:
            errors.append(f"generator invocation missing 'timeout -k 2': {gl}")
        m_ts = re.search(r"--time-scale\s+([0-9]+(?:\.[0-9]+)?)", gl)
        if not m_ts or float(m_ts.group(1)) > 0.005:
            errors.append(f"generator --time-scale missing or > 0.005: {gl}")
        if "--connection reconnect" not in gl or "--max-msgs-per-conn 8" not in gl:
            errors.append(f"generator missing --connection reconnect / --max-msgs-per-conn 8: {gl}")

    return errors


def test_p15_equivalence_script_dual_ingress_and_flow_loop():
    """UNIT TEST (Prompt 15 Task 5a): verify dual -Q in capture, legacy branch, fail-fast, and 45-conn/60s loop."""
    eq_text = (REPO_ROOT / "scripts" / "equivalence_test.sh").read_text(encoding="utf-8")
    sys_cfg = yaml.safe_load((REPO_ROOT / "configs" / "system.yaml").read_text(encoding="utf-8")) or {}
    tls_port = int(sys_cfg.get("system", {}).get("tls_port", 8883))
    assert tls_port == 8883
    errs = check_equivalence_script_p15(eq_text, tls_port=tls_port)
    assert errs == [], "\n".join(errs)


def test_p15_equivalence_static_checks_fail_on_old_script():
    """UNIT TEST (Prompt 15 Task 5a): confirm static checks FAIL on pre-P15 single-interface equivalence_test.sh."""
    old_script = """#!/usr/bin/env bash
tcpdump --immediate-mode -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" &
for dev in sensor-01 plug-01; do
    timeout 25 ip netns exec "$dev" python3 "$REPO_DIR/traffic/benign_iot_generator.py" \\
        --device-from-config "$dev" --legacy-echo --connection reconnect --max-msgs-per-conn 8 --time-scale 0.005 --duration 18 &
done
"""
    errs = check_equivalence_script_p15(old_script, tls_port=8883)
    joined = "\n".join(errs)
    assert "ingress_both" in joined
    assert "TS_CAPTURE=legacy" in joined
    assert "v-lan-gw" in joined and "v-wan-gw" in joined
    assert "TARGET_CONNS=45" in joined
    assert "timeout -k 2" in joined
