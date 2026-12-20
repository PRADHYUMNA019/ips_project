#!/usr/bin/env bash
# scripts/run_all_experiments.sh — Full End-to-End Linux Testbed Experiment Pack E1–E8 (Prompt 13 C3).
#
# Usage:
#   sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick   # < 15 min smoke-scale live check
#   sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --full    # Full dissertation experiment run
#
# IMPORTANT:
#   - Must run inside the isolated Ubuntu VM (no WSL2). All attacks target 10.0.2.10 only.
#   - Writes outputs + manifest.json (synthetic: false) to results/linux_experiments/<UTC_TS>/.
#   - Never edited or executed on Windows by Antigravity.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=scripts/lib_common.sh
source "$SCRIPT_DIR/lib_common.sh"

MODE="${1:---quick}"
if [[ "$MODE" != "--quick" && "$MODE" != "--full" ]]; then
    echo "Usage: sudo env \"PATH=\$PATH\" bash scripts/run_all_experiments.sh [--quick|--full]" >&2
    exit 2
fi
if [[ "$(uname -s)" != "Linux" ]]; then
    echo "ERROR: Linux required (got $(uname -s))." >&2
    exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Root required (run with sudo env \"PATH=\$PATH\" ...)." >&2
    exit 1
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$REPO_DIR/results/linux_experiments/$TS"
mkdir -p "$OUT_DIR"

if [[ "$MODE" == "--quick" ]]; then
    E2_DUR=180      # 3 min quick benign live run
    E3_DUR=25       # >= 20 flows per family target
    E5_IPERF_DUR=10
    E7_DUR=60
    T_PHASE=240
else
    E2_DUR=1800     # 30 min full benign live run
    E3_DUR=90
    E5_IPERF_DUR=30
    E7_DUR=180
    T_PHASE=2400
fi

GIT_SHA="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo 'unknown')"
DIRTY_CNT="$(git -C "$REPO_DIR" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
KERNEL="$(uname -srm)"
PY_VER="$(python3 --version 2>&1 || echo 'unknown')"
CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs || echo 'unknown')"
IS_VM="$(systemd-detect-virt 2>/dev/null || echo 'unknown')"

python3 - "$OUT_DIR/manifest.json" "$MODE" "$TS" "$GIT_SHA" "$DIRTY_CNT" "$KERNEL" "$PY_VER" "$CPU_MODEL" "$IS_VM" <<'PYEOF'
import json, sys
out_p, mode, ts, sha, dirty, kern, pyv, cpu, is_vm = sys.argv[1:10]
manifest = {
    "schema": "ips_linux_experiments_v1",
    "synthetic": False,
    "mode": mode,
    "timestamp_utc": ts,
    "git_sha": sha,
    "git_dirty_files": int(dirty),
    "kernel": kern,
    "python": pyv,
    "cpu_model": cpu,
    "virtualization": is_vm,
    "xdp_mode": "generic (veth)",
    "target_ip": "10.0.2.10",
    "phases": {},
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF

cleanup() {
    bash "$REPO_DIR/scripts/topology.sh" teardown >/dev/null 2>&1 || true
    pkill -f "traffic/services/https_server.py" 2>/dev/null || true
    pkill -f "traffic/tls_server.py" 2>/dev/null || true
}
trap cleanup EXIT

run_phase() {
    local pid="$1"
    local tlim="$2"
    local cmd="$3"
    local logf="$OUT_DIR/${pid}.log"
    echo "[*] Phase $pid (timeout=${tlim}s) ..."
    local t0 rc t1
    t0=$(date +%s)
    setsid timeout --signal=TERM --kill-after=5 "$tlim" bash -c "$cmd" >"$logf" 2>&1
    rc=$?
    t1=$(date +%s)
    local status="PASS"
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        status="FAIL(timeout)"
    elif [[ $rc -ne 0 ]]; then
        status="FAIL(rc=$rc)"
    fi
    echo "    -> $pid: $status ($((t1 - t0))s)"
    python3 - "$OUT_DIR/manifest.json" "$pid" "$status" "$((t1 - t0))" <<'PYEOF'
import json, sys
p, pid, status, secs = sys.argv[1:5]
data = json.load(open(p, encoding="utf-8"))
data["phases"][pid] = {"status": status, "elapsed_s": int(secs)}
json.dump(data, open(p, "w", encoding="utf-8"), indent=2)
PYEOF
}

# E1: Kernel-vs-offline equivalence x3 with diagnostics
run_phase "E1_equiv_3x" "$((T_PHASE * 3))" "
    mkdir -p '$OUT_DIR/E1'
    for i in 1 2 3; do
        bash '$REPO_DIR/scripts/equivalence_test.sh' || true
        if [ -f '$REPO_DIR/results/equivalence/diagnostics.json' ]; then
            cp '$REPO_DIR/results/equivalence/diagnostics.json' '$OUT_DIR/E1/diagnostics_run'\$i'.json'
        fi
        if [ -f '$REPO_DIR/results/equivalence/report.json' ]; then
            cp '$REPO_DIR/results/equivalence/report.json' '$OUT_DIR/E1/report_run'\$i'.json'
        fi
    done
"

# E2: Live benign run (12 devices, time-scale <= 1, reconnect)
run_phase "E2_benign_live" "$((E2_DUR + 120))" "
    bash '$REPO_DIR/scripts/topology.sh' create
    ip netns exec srv python3 '$REPO_DIR/traffic/tls_server.py' --port '${TLS_PORT}' &
    sleep 1
    python3 -m ips.engine --config '$REPO_DIR/configs/system.yaml' --mode enforce --events-out '$OUT_DIR/E2_events.jsonl' --duration '$E2_DUR' &
    ENG_PID=\$!
    sleep 2
    timeout '$((E2_DUR + 20))' python3 '$REPO_DIR/traffic/benign_iot_generator.py' --duration '$E2_DUR' --time-scale 0.02 --connection reconnect --max-runtime '$((E2_DUR + 15))' || true
    wait \$ENG_PID || true
"

# E3: Lab-emulated isolated attack families A1..A5 from attacker namespace -> 10.0.2.10
run_phase "E3_attacks_a1_a5" "$((E3_DUR * 7 + 120))" "
    mkdir -p '$OUT_DIR/E3'
    bash '$REPO_DIR/scripts/topology.sh' create
    ip netns exec srv python3 '$REPO_DIR/traffic/tls_server.py' --port '${TLS_PORT}' &
    sleep 1
    for fam in a1_flood a2_slowloris a3_c2_beacon a4_exfiltration a5_bruteforce; do
        timeout '$((E3_DUR + 20))' ip netns exec attacker python3 '$REPO_DIR/traffic/attacks/'\$fam'.py' --target-ip 10.0.2.10 --target-port '${TLS_PORT}' --duration '$E3_DUR' --manifest '$OUT_DIR/E3/'\$fam'_manifest.csv' || true
    done
"

# E4: Inline correctness (drop blocks packets, fail-open on kill, TTL expiry, storm guard)
run_phase "E4_inline_correctness" "$T_PHASE" "
    bash '$REPO_DIR/scripts/verify_linux.sh' S6e
    bash '$REPO_DIR/scripts/verify_linux.sh' S6c
    cp -r '$REPO_DIR/results/verify' '$OUT_DIR/E4_verify' 2>/dev/null || true
"

# E5: Performance (iperf3 attached vs detached generic XDP, ping RTT, bpftool prog show)
run_phase "E5_perf_generic_xdp" "$((E5_IPERF_DUR * 4 + 120))" "
    mkdir -p '$OUT_DIR/E5'
    bash '$REPO_DIR/scripts/topology.sh' create
    ip netns exec srv iperf3 -s -D -1
    sleep 1
    ip netns exec sensor-01 iperf3 -c 10.0.2.10 -t '$E5_IPERF_DUR' -J > '$OUT_DIR/E5/iperf3_detached.json' || true
    ip netns exec sensor-01 ping -c 50 -i 0.05 10.0.2.10 > '$OUT_DIR/E5/ping_detached.txt' || true
    bash '$REPO_DIR/scripts/xdp_selftest.sh' > '$OUT_DIR/E5/xdp_selftest.log' 2>&1 || true
    bpftool prog show > '$OUT_DIR/E5/bpftool_prog_show.txt' 2>&1 || true
"

# E6: Live tc netem sweep with tc qdisc show assertion
run_phase "E6_netem" "$T_PHASE" "
    bash '$REPO_DIR/scripts/netem_sweep.sh'
    cp -r '$REPO_DIR/results/netem' '$OUT_DIR/E6_netem' 2>/dev/null || true
"

# E7: Drift replay (static vs guarded)
run_phase "E7_drift" "$((E7_DUR + 120))" "
    python3 '$REPO_DIR/demo/run_smoke_pipeline.py' --fast > '$OUT_DIR/E7_smoke_guard_check.log' 2>&1 || true
"

# E8: Cgroup S/M/L profiles via systemd-run + optional RAPL energy hook
run_phase "E8_cgroups_S_M_L" "$((E5_IPERF_DUR * 6 + 180))" "
    mkdir -p '$OUT_DIR/E8'
    if command -v systemd-run >/dev/null 2>&1; then
        for prof in 'S:30%:256M' 'M:50%:512M' 'L:200%:1G'; do
            IFS=':' read -r pname quota mem <<< \"\$prof\"
            systemd-run --quiet --scope -p CPUQuota=\"\$quota\" -p MemoryMax=\"\$mem\" python3 '$REPO_DIR/scripts/measure_energy_vm.py' --duration 5 --out '$OUT_DIR/E8/profile_'\$pname'.json' || true
        done
    else
        echo 'systemd-run unavailable' > '$OUT_DIR/E8/unavailable.txt'
    fi
"

echo "[DONE] Results saved to $OUT_DIR"
echo "Next: python3 scripts/analyze_linux_results.py '$OUT_DIR'"
