#!/usr/bin/env bash
# scripts/run_all_experiments.sh — Linux testbed experiment pack E1–E8 (rewritten in P16).
#
# Usage:
#   sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --quick   # smoke-scale live check
#   sudo env "PATH=$PATH" bash scripts/run_all_experiments.sh --full    # full experiment run
#   DRY_RUN=1 bash scripts/run_all_experiments.sh --quick               # prints commands, runs nothing
#
# What each phase measures (all on the isolated 14-namespace testbed, generic XDP on veth, inside a VM):
#   E1  kernel-vs-offline equivalence x3 (scripts/equivalence_test.sh)
#   E2  live benign fleet (12 devices) through the gateway with the engine in ENFORCE mode
#   E3  attack families A1..A5 from the attacker namespace, one engine run per family
#   E4  inline correctness stages S6e + S6c (kernel drop, flow lifecycle / storm guard)
#   E5  throughput + RTT with XDP detached vs attached (iperf3, ping)
#   E6  tc netem impairment profiles with live traffic and the engine in OBSERVE mode
#   E7  drift guard replay — SYNTHETIC (smoke pipeline), NOT a live measurement; labelled as such
#   E8  engine inside systemd cgroup profiles S/M/L (CPU quota, memory cap) with a live fleet
#
# A phase is PASS only if its command sequence succeeded AND its expected artifact files exist and are
# non-empty. Nothing is hidden behind `|| true` except the E1 equivalence verdict itself (a pre-registered
# FAIL is a measurement, not a harness error).
#
# Writes results/linux_experiments/<UTC_TS>/ (override with EXPERIMENT_OUT_DIR). Then run:
#   python3 scripts/analyze_linux_results.py results/linux_experiments/<UTC_TS>
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=scripts/lib_common.sh
source "$SCRIPT_DIR/lib_common.sh"
cd "$REPO_DIR" || exit 1

MODE="${1:---quick}"
DRY_RUN="${DRY_RUN:-0}"
if [[ "$MODE" != "--quick" && "$MODE" != "--full" ]]; then
    echo "Usage: sudo env \"PATH=\$PATH\" bash scripts/run_all_experiments.sh [--quick|--full]" >&2
    exit 2
fi
if [[ "$DRY_RUN" != "1" ]]; then
    if [[ "$(uname -s)" != "Linux" ]]; then
        echo "ERROR: Linux required (got $(uname -s))." >&2
        exit 1
    fi
    if [[ $EUID -ne 0 ]]; then
        echo "ERROR: Root required (run with sudo env \"PATH=\$PATH\" ...)." >&2
        exit 1
    fi
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${EXPERIMENT_OUT_DIR:-$REPO_DIR/results/linux_experiments/$TS}"
mkdir -p "$OUT_DIR"
echo "[*] run_all_experiments ($MODE) started; output dir: $OUT_DIR"
echo "[*] Phases print only when they finish; watch live with: tail -f $OUT_DIR/E*.log"

ATTACKER_IP="10.0.1.4"
SRV_IP="10.0.2.10"
FAMILIES="a1_flood a2_slowloris a3_c2_beacon a4_exfiltration a5_bruteforce"
# Arrays cannot be exported into the `bash -c` phase shells, so profiles are ';'-separated strings.
NETEM_PROFILES_STR="clean 0 0 0 0;mild_wifi 5 2 0.1 0.5;mod_jitter 15 10 0.5 1.0;high_jitter 30 20 1.0 2.0;severe_wan 50 20 2.0 5.0"
# S512 is a SUPPLEMENTARY probe: the 256M profile S could not start the BCC engine on the 2026-12-22 VM run (compile step),
# so S512 (S CPU quota, 512M) helps show where the memory floor is. It is not one of the three pre-registered profiles.
CGROUP_PROFILES_STR="S 30% 256M;M 50% 512M;L 200% 1G;S512 30% 512M"
# Fleet generators use --time-scale 0.02 (MULTIPLIES inter-message intervals: 50x faster than the device profile).

if [[ "$MODE" == "--quick" ]]; then
    E1_RUNS=3
    E2_DUR=120
    E3_DUR=25
    E5_DUR=10
    E6_DUR=20
    E8_DUR=40
    T_PHASE=600
else
    E1_RUNS=3
    E2_DUR=1800
    E3_DUR=90
    E5_DUR=30
    E6_DUR=60
    E8_DUR=120
    T_PHASE=3000
fi

export REPO_DIR OUT_DIR TLS_PORT HTTPS_PORT EARLY_N DRY_RUN MODE ATTACKER_IP SRV_IP FAMILIES
export NETEM_PROFILES_STR CGROUP_PROFILES_STR
export E1_RUNS E2_DUR E3_DUR E5_DUR E6_DUR E8_DUR T_PHASE

# ---------------------------------------------------------------------------
# Wrappers (everything external goes through these so DRY_RUN can print instead of execute)
# ---------------------------------------------------------------------------
BG_PID=0
run_fg() {
    if [[ "$DRY_RUN" == "1" ]]; then
        echo "[dry-run] $*"
        return 0
    fi
    "$@"
}

run_bg() {
    if [[ "$DRY_RUN" == "1" ]]; then
        echo "[dry-run &] $*"
        BG_PID=0
        return 0
    fi
    "$@" &
    BG_PID=$!
}

nap() {
    [[ "$DRY_RUN" == "1" ]] && return 0
    sleep "$1"
}

have_cmd() {
    [[ "$DRY_RUN" == "1" ]] && return 0
    command -v "$1" >/dev/null 2>&1
}

require_cmd() {
    if ! have_cmd "$1"; then
        echo "ERROR: required tool '$1' not found. Install with: sudo apt install -y ${2:-$1}" >&2
        return 1
    fi
}

topo_up() {
    run_fg bash "$REPO_DIR/scripts/topology.sh" create >>"$OUT_DIR/topology.log" 2>&1
}

xdp_off() {
    for dev in v-lan-gw v-wan-gw; do
        run_fg ip link set dev "$dev" xdpgeneric off >/dev/null 2>&1 || true
        run_fg ip link set dev "$dev" xdp off >/dev/null 2>&1 || true
    done
}

srv_start() {
    local logf="$1"
    run_bg ip netns exec srv python3 "$REPO_DIR/traffic/tls_server.py" >"$logf" 2>&1
    nap 1.5
}

ENGINE_PID=0
# engine_start <mode> <events.jsonl> <telemetry.jsonl> <duration_s> <logfile>
engine_start() {
    local mode="$1" ev="$2" tel="$3" dur="$4" logf="$5"
    rm -f "$ev" "$tel"
    if [[ "$DRY_RUN" == "1" ]]; then
        echo "[dry-run &] python3 -m ips.engine --config $REPO_DIR/configs/system.yaml --mode $mode --events-out $ev --telemetry-out $tel --duration $dur"
        ENGINE_PID=0
        return 0
    fi
    python3 -m ips.engine --config "$REPO_DIR/configs/system.yaml" --mode "$mode" \
        --events-out "$ev" --telemetry-out "$tel" --duration "$dur" >"$logf" 2>&1 &
    ENGINE_PID=$!
    # The engine creates the events file only after BCC compile + XDP attach + ring-buffer setup succeeded.
    local i
    for i in $(seq 1 360); do
        [[ -f "$ev" ]] && return 0
        if ! kill -0 "$ENGINE_PID" 2>/dev/null; then
            echo "ERROR: engine exited before becoming ready; last log lines:" >&2
            tail -n 20 "$logf" >&2 || true
            return 1
        fi
        sleep 0.25
    done
    echo "ERROR: engine readiness timeout (90 s)" >&2
    return 1
}

engine_stop() {
    [[ "$DRY_RUN" == "1" ]] && return 0
    if [[ "$ENGINE_PID" -gt 0 ]] && kill -0 "$ENGINE_PID" 2>/dev/null; then
        kill -TERM "$ENGINE_PID" 2>/dev/null || true
        local i
        for i in $(seq 1 100); do
            kill -0 "$ENGINE_PID" 2>/dev/null || break
            sleep 0.2
        done
        kill -KILL "$ENGINE_PID" 2>/dev/null || true
    fi
    wait "$ENGINE_PID" 2>/dev/null || true
    ENGINE_PID=0
    xdp_off
}

FLEET_PIDS=()
# fleet_start <duration_s> <logdir> [max_devices]  — one generator per device, inside its own namespace
fleet_start() {
    local dur="$1" logdir="$2" maxdev="${3:-0}" n=0 dev_id _rest
    FLEET_PIDS=()
    while read -r dev_id _rest; do
        [[ -z "$dev_id" ]] && continue
        if [[ "$maxdev" -gt 0 && "$n" -ge "$maxdev" ]]; then
            break
        fi
        run_bg ip netns exec "$dev_id" timeout -k 2 "$((dur + 20))" python3 "$REPO_DIR/traffic/benign_iot_generator.py" \
            --device-from-config "$dev_id" \
            --legacy-echo \
            --connection reconnect \
            --max-msgs-per-conn 8 \
            --time-scale 0.02 \
            --duration "$dur" \
            --max-runtime "$((dur + 15))" >"$logdir/gen_${dev_id}.log" 2>&1
        FLEET_PIDS+=("$BG_PID")
        n=$((n + 1))
    done < <(if [[ "$DRY_RUN" == "1" ]]; then printf 'sensor-01 10.0.1.10\nplug-01 10.0.1.20\n'; else bash "$REPO_DIR/scripts/topology.sh" list; fi)
}

fleet_wait() {
    local p
    for p in "${FLEET_PIDS[@]}"; do
        [[ "$p" -gt 0 ]] && wait "$p" 2>/dev/null
    done
    return 0
}

# ---------------------------------------------------------------------------
# Manifest + phase runner
# ---------------------------------------------------------------------------
GIT_SHA="$(git -C "$REPO_DIR" rev-parse HEAD 2>/dev/null || echo 'unknown')"
DIRTY_CNT="$(git -C "$REPO_DIR" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
KERNEL="$(uname -srm)"
PY_VER="$(python3 --version 2>&1 || echo 'unknown')"
CPU_MODEL="$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs || echo 'unknown')"
IS_VM="$(systemd-detect-virt 2>/dev/null || echo 'unknown')"

python3 - "$OUT_DIR/manifest.json" "$MODE" "$TS" "$GIT_SHA" "$DIRTY_CNT" "$KERNEL" "$PY_VER" "$CPU_MODEL" "$IS_VM" "$DRY_RUN" <<'PYEOF'
import json, sys
out_p, mode, ts, sha, dirty, kern, pyv, cpu, is_vm, dry = sys.argv[1:11]
manifest = {
    "schema": "ips_linux_experiments_v2",
    "synthetic": False,
    "dry_run": dry == "1",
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
    "attacker_ip": "10.0.1.4",
    "fleet_time_scale": 0.02,
    "phases": {},
}
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PYEOF

# Tool inventory (written once; phases fail early with an apt hint if a tool they need is missing)
TOOLS_JSON="$OUT_DIR/tools.json"
{
    echo "{"
    first=1
    for t in ip tcpdump tc bpftool iperf3 ping systemd-run clang python3; do
        if command -v "$t" >/dev/null 2>&1; then present=true; else present=false; fi
        [[ $first -eq 0 ]] && echo ","
        printf '  "%s": %s' "$t" "$present"
        first=0
    done
    echo
    echo "}"
} >"$TOOLS_JSON"

cleanup() {
    run_fg pkill -f "ips.engine" 2>/dev/null || true
    run_fg pkill -f "traffic/tls_server.py" 2>/dev/null || true
    run_fg pkill -f "benign_iot_generator.py" 2>/dev/null || true
    run_fg pkill -f "traffic/attacks/" 2>/dev/null || true
    run_fg pkill -x iperf3 2>/dev/null || true
    run_fg tc qdisc del dev v-lan-gw root 2>/dev/null || true
    xdp_off
    run_fg bash "$REPO_DIR/scripts/topology.sh" teardown >/dev/null 2>&1 || true
}
trap cleanup EXIT
export -f run_fg run_bg nap have_cmd require_cmd topo_up xdp_off srv_start engine_start engine_stop fleet_start fleet_wait

record_phase() {
    python3 - "$OUT_DIR/manifest.json" "$1" "$2" "$3" "$4" "$5" <<'PYEOF'
import json, sys
p, pid, status, secs, synthetic, missing = sys.argv[1:7]
data = json.load(open(p, encoding="utf-8"))
entry = {"status": status, "elapsed_s": int(secs)}
if synthetic == "1":
    entry["synthetic"] = True
if missing:
    entry["missing_artifacts"] = missing.split(",")
data["phases"][pid] = entry
json.dump(data, open(p, "w", encoding="utf-8"), indent=2)
PYEOF
}

# run_phase <id> <timeout_s> <function> <synthetic 0|1> <expected_artifact>...
run_phase() {
    local pid="$1" tlim="$2" fn="$3" synthetic="$4"
    shift 4
    local logf="$OUT_DIR/${pid}.log" t0 t1 rc status missing=() f
    echo "[*] Phase $pid (timeout=${tlim}s) ... log: $logf"
    t0=$(date +%s)
    if [[ "$DRY_RUN" == "1" ]]; then
        bash -c "$fn" >"$logf" 2>&1
        rc=$?
    else
        setsid timeout --signal=TERM --kill-after=10 "$tlim" bash -c "$fn" >"$logf" 2>&1
        rc=$?
    fi
    t1=$(date +%s)
    status="PASS"
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        status="FAIL(timeout)"
    elif [[ $rc -ne 0 ]]; then
        status="FAIL(rc=$rc)"
    elif [[ "$DRY_RUN" != "1" ]]; then
        for f in "$@"; do
            if [[ ! -s "$f" ]]; then
                missing+=("${f#"$OUT_DIR"/}")
            fi
        done
        if [[ ${#missing[@]} -gt 0 ]]; then
            status="FAIL(missing-artifacts)"
        fi
    fi
    # Per-phase cleanup so one phase can never leave servers, engines or qdiscs behind for the next.
    cleanup
    echo "    -> $pid: $status ($((t1 - t0))s)"
    local missing_csv=""
    if [[ ${#missing[@]} -gt 0 ]]; then
        missing_csv="$(IFS=,; echo "${missing[*]}")"
    fi
    record_phase "$pid" "$status" "$((t1 - t0))" "$synthetic" "$missing_csv"
}

# ---------------------------------------------------------------------------
# Phase bodies (shell functions, executed via `bash -c <name>` with exported functions)
# ---------------------------------------------------------------------------
phase_E1() {
    mkdir -p "$OUT_DIR/E1"
    local i
    for i in $(seq 1 "$E1_RUNS"); do
        # A pre-registered S6 FAIL makes equivalence_test.sh exit non-zero; that is a result, not a harness error.
        run_fg bash "$REPO_DIR/scripts/equivalence_test.sh" || true
        for f in diagnostics.json report.json report.md mismatches.csv one_sided_flows.csv capture_meta.json; do
            if [[ -f "$REPO_DIR/results/equivalence/$f" ]]; then
                cp "$REPO_DIR/results/equivalence/$f" "$OUT_DIR/E1/run${i}_$f"
            fi
        done
        # analyze_linux_results.py reads report_run<N>.json / diagnostics_run<N>.json
        [[ -f "$OUT_DIR/E1/run${i}_report.json" ]] && cp "$OUT_DIR/E1/run${i}_report.json" "$OUT_DIR/E1/report_run${i}.json"
        [[ -f "$OUT_DIR/E1/run${i}_diagnostics.json" ]] && cp "$OUT_DIR/E1/run${i}_diagnostics.json" "$OUT_DIR/E1/diagnostics_run${i}.json"
    done
    return 0
}
export -f phase_E1

phase_E2() {
    local d="$OUT_DIR/E2"
    mkdir -p "$d"
    topo_up || return 1
    srv_start "$d/tls_server.log"
    engine_start enforce "$d/events.jsonl" "$d/telemetry.jsonl" "$((E2_DUR + 60))" "$d/engine.log" || return 1
    nap 2
    fleet_start "$E2_DUR" "$d"
    fleet_wait
    nap 3
    engine_stop
}
export -f phase_E2

phase_E3() {
    local d="$OUT_DIR/E3" fam extra rc=0
    mkdir -p "$d"
    topo_up || return 1
    srv_start "$d/tls_server.log"
    for fam in $FAMILIES; do
        extra=""
        # A3 beacons: reconnect mode with a short interval so every beacon is a fresh flow within the window.
        [[ "$fam" == "a3_c2_beacon" ]] && extra="--mode reconnect --interval 2 --jitter 0.3"
        if ! engine_start enforce "$d/${fam}_events.jsonl" "$d/${fam}_telemetry.jsonl" "$((E3_DUR + 60))" "$d/${fam}_engine.log"; then
            echo "ERROR: engine failed for $fam" >&2
            rc=1
            engine_stop
            continue
        fi
        nap 2
        # shellcheck disable=SC2086
        run_fg ip netns exec attacker timeout -k 2 "$((E3_DUR + 20))" python3 "$REPO_DIR/traffic/attacks/${fam}.py" \
            --target "$SRV_IP" --port "$TLS_PORT" --duration "$E3_DUR" \
            --manifest "$d/${fam}_manifest.csv" --run-id "e3_${fam}" $extra >"$d/${fam}_attack.log" 2>&1
        echo "    attack $fam rc=$? (non-zero is expected when the engine drops the flow)"
        nap 4
        engine_stop
    done
    return "$rc"
}
export -f phase_E3

phase_E4() {
    local rc=0
    mkdir -p "$OUT_DIR/E4_verify"
    run_fg bash "$REPO_DIR/scripts/verify_linux.sh" S6e || rc=1
    [[ -f "$REPO_DIR/results/verify/REPORT.md" ]] && cp "$REPO_DIR/results/verify/REPORT.md" "$OUT_DIR/E4_verify/REPORT_S6e.md"
    run_fg bash "$REPO_DIR/scripts/verify_linux.sh" S6c || rc=1
    [[ -f "$REPO_DIR/results/verify/REPORT.md" ]] && cp "$REPO_DIR/results/verify/REPORT.md" "$OUT_DIR/E4_verify/REPORT_S6c.md"
    return "$rc"
}
export -f phase_E4

phase_E5() {
    local d="$OUT_DIR/E5"
    mkdir -p "$d"
    require_cmd iperf3 || return 1
    topo_up || return 1
    # --- XDP detached baseline
    run_bg ip netns exec srv iperf3 -s -1
    nap 1
    run_fg ip netns exec sensor-01 iperf3 -c "$SRV_IP" -t "$E5_DUR" -J >"$d/iperf3_detached.json" 2>"$d/iperf3_detached.err" || return 1
    run_fg ip netns exec sensor-01 ping -c 50 -i 0.05 "$SRV_IP" >"$d/ping_detached.txt" 2>&1 || return 1
    # --- XDP attached (engine in OBSERVE mode so nothing is dropped)
    engine_start observe "$d/events.jsonl" "$d/telemetry.jsonl" "$((E5_DUR * 3 + 90))" "$d/engine.log" || return 1
    nap 2
    run_fg bash -c "bpftool prog show >'$d/bpftool_prog_show.txt' 2>&1; bpftool map show >'$d/bpftool_map_show.txt' 2>&1" || true
    run_bg ip netns exec srv iperf3 -s -1
    nap 1
    run_fg ip netns exec sensor-01 iperf3 -c "$SRV_IP" -t "$E5_DUR" -J >"$d/iperf3_attached.json" 2>"$d/iperf3_attached.err" || { engine_stop; return 1; }
    run_fg ip netns exec sensor-01 ping -c 50 -i 0.05 "$SRV_IP" >"$d/ping_attached.txt" 2>&1 || { engine_stop; return 1; }
    engine_stop
}
export -f phase_E5

phase_E6() {
    local d="$OUT_DIR/E6" prof pname dly jit loss reord rc=0 profs=()
    IFS=';' read -ra profs <<<"$NETEM_PROFILES_STR"
    mkdir -p "$d"
    require_cmd tc iproute2 || return 1
    topo_up || return 1
    srv_start "$d/tls_server.log"
    # 1) existing assertion sweep (checks tc qdisc really shows netem; its python part is an OFFLINE simulation)
    run_fg bash "$REPO_DIR/scripts/netem_sweep.sh" --dev v-lan-gw >"$d/netem_sweep_assert.log" 2>&1 || rc=1
    # 2) live traffic under each profile. netem sits on v-lan-gw egress (gateway -> LAN direction).
    for prof in "${profs[@]}"; do
        read -r pname dly jit loss reord <<<"$prof"
        run_fg tc qdisc del dev v-lan-gw root 2>/dev/null || true
        if [[ "$dly" != "0" ]]; then
            run_fg tc qdisc replace dev v-lan-gw root netem delay "${dly}ms" "${jit}ms" loss "${loss}%" reorder "${reord}%" 50%
            run_fg bash -c "tc qdisc show dev v-lan-gw >'$d/${pname}_qdisc.txt' 2>&1"
        else
            run_fg bash -c "echo 'no netem (clean baseline)' >'$d/${pname}_qdisc.txt'"
        fi
        if ! engine_start observe "$d/${pname}_events.jsonl" "$d/${pname}_telemetry.jsonl" "$((E6_DUR + 60))" "$d/${pname}_engine.log"; then
            rc=1
            engine_stop
            continue
        fi
        nap 2
        fleet_start "$E6_DUR" "$d" 4
        fleet_wait
        nap 3
        engine_stop
    done
    run_fg tc qdisc del dev v-lan-gw root 2>/dev/null || true
    return "$rc"
}
export -f phase_E6

phase_E7() {
    # SYNTHETIC: replays the smoke pipeline (synthetic data). It is NOT a live drift measurement and is
    # excluded from the live pass rate by the analyzer. A live multi-hour drift replay is not implemented.
    run_fg python3 "$REPO_DIR/demo/run_smoke_pipeline.py" --fast >"$OUT_DIR/E7_smoke_guard_check.log" 2>&1
}
export -f phase_E7

# E8: run the ENGINE itself inside a cgroup-v2 scope with a CPU quota and a memory cap while a live fleet drives it.
phase_E8() {
    local d="$OUT_DIR/E8" prof pname quota mem cg snap sampler rc=0 unit profs=() erc
    IFS=';' read -ra profs <<<"$CGROUP_PROFILES_STR"
    mkdir -p "$d"
    require_cmd systemd-run systemd || return 1
    for prof in "${profs[@]}"; do
        read -r pname quota mem <<<"$prof"
        topo_up || return 1
        srv_start "$d/tls_server_${pname}.log"
        unit="ips-e8-${pname}-$$"
        snap="$d/profile_${pname}.cgroup.txt"
        rm -f "$d/events_${pname}.jsonl" "$d/telemetry_${pname}.jsonl"
        if [[ "$DRY_RUN" == "1" ]]; then
            echo "[dry-run &] systemd-run --scope --quiet --unit=$unit -p CPUQuota=$quota -p MemoryMax=$mem python3 -m ips.engine --mode observe --duration $((E8_DUR + 30))"
        else
            systemd-run --scope --quiet --unit="$unit" -p CPUQuota="$quota" -p MemoryMax="$mem" \
                python3 -m ips.engine --config "$REPO_DIR/configs/system.yaml" --mode observe \
                --events-out "$d/events_${pname}.jsonl" --telemetry-out "$d/telemetry_${pname}.jsonl" \
                --duration "$((E8_DUR + 30))" >"$d/engine_${pname}.log" 2>&1 &
            ENGINE_PID=$!
            # wait for readiness, or for an early death (e.g. OOM kill under a tight memory cap, which is a valid finding)
            local i ready=0
            for i in $(seq 1 360); do
                [[ -f "$d/events_${pname}.jsonl" ]] && { ready=1; break; }
                kill -0 "$ENGINE_PID" 2>/dev/null || break
                sleep 0.25
            done
            cg="$(systemctl show -p ControlGroup --value "${unit}.scope" 2>/dev/null)"
            : >"$snap"
            # Sample the scope cgroup every 2 s; the last snapshot before the scope disappears is kept.
            (
                while kill -0 "$ENGINE_PID" 2>/dev/null; do
                    if [[ -n "$cg" && -d "/sys/fs/cgroup${cg}" ]]; then
                        {
                            echo "## cpu.stat"; cat "/sys/fs/cgroup${cg}/cpu.stat" 2>/dev/null
                            echo "## memory.peak"; cat "/sys/fs/cgroup${cg}/memory.peak" 2>/dev/null
                            echo "## memory.events"; cat "/sys/fs/cgroup${cg}/memory.events" 2>/dev/null
                        } >"${snap}.tmp" && mv "${snap}.tmp" "$snap"
                    fi
                    sleep 2
                done
            ) &
            sampler=$!
            if [[ "$ready" == "1" ]]; then
                nap 2
                fleet_start "$E8_DUR" "$d" 4
                fleet_wait
            fi
            wait "$ENGINE_PID" 2>/dev/null
            erc=$?
            echo "engine_exit_rc=$erc" >>"$snap"
            if [[ "$ready" != "1" || $erc -ne 0 ]]; then
                # Startup failure under a cgroup cap is a finding, not a harness error: keep the evidence.
                {
                    echo "## engine log (tail)"; tail -n 20 "$d/engine_${pname}.log" 2>/dev/null
                    echo "## kernel log (oom/killed, last 10)"; dmesg 2>/dev/null | grep -iE "out of memory|oom|killed process" | tail -n 10
                } >"$d/profile_${pname}.failure.txt" 2>&1
            fi
            wait "$sampler" 2>/dev/null
            ENGINE_PID=0
            xdp_off
        fi
    done
    # optional RAPL probe (usually unavailable inside a VM; labelled ESTIMATE/unavailable by the script)
    run_fg python3 "$REPO_DIR/scripts/measure_energy_vm.py" --duration 5 --out "$d/energy_probe.json" || true
    return "$rc"
}
export -f phase_E8

# ---------------------------------------------------------------------------
# Run the phases
# ---------------------------------------------------------------------------
run_phase "E1_equiv_3x" "$((T_PHASE * 2))" phase_E1 0 "$OUT_DIR/E1/report_run1.json"
run_phase "E2_benign_live" "$((E2_DUR + 240))" phase_E2 0 "$OUT_DIR/E2/telemetry.jsonl" "$OUT_DIR/E2/events.jsonl"
run_phase "E3_attacks_a1_a5" "$(((E3_DUR + 120) * 5))" phase_E3 0 \
    "$OUT_DIR/E3/a1_flood_telemetry.jsonl" "$OUT_DIR/E3/a1_flood_manifest.csv" \
    "$OUT_DIR/E3/a2_slowloris_telemetry.jsonl" "$OUT_DIR/E3/a2_slowloris_manifest.csv" \
    "$OUT_DIR/E3/a3_c2_beacon_telemetry.jsonl" "$OUT_DIR/E3/a3_c2_beacon_manifest.csv" \
    "$OUT_DIR/E3/a4_exfiltration_telemetry.jsonl" "$OUT_DIR/E3/a4_exfiltration_manifest.csv" \
    "$OUT_DIR/E3/a5_bruteforce_telemetry.jsonl" "$OUT_DIR/E3/a5_bruteforce_manifest.csv"
run_phase "E4_inline_correctness" "$T_PHASE" phase_E4 0 "$OUT_DIR/E4_verify/REPORT_S6e.md" "$OUT_DIR/E4_verify/REPORT_S6c.md"
run_phase "E5_perf_generic_xdp" "$((E5_DUR * 3 + 400))" phase_E5 0 \
    "$OUT_DIR/E5/iperf3_detached.json" "$OUT_DIR/E5/iperf3_attached.json" \
    "$OUT_DIR/E5/ping_detached.txt" "$OUT_DIR/E5/ping_attached.txt" "$OUT_DIR/E5/bpftool_prog_show.txt"
run_phase "E6_netem_live" "$(((E6_DUR + 120) * 5 + 200))" phase_E6 0 \
    "$OUT_DIR/E6/clean_telemetry.jsonl" "$OUT_DIR/E6/severe_wan_telemetry.jsonl" "$OUT_DIR/E6/severe_wan_qdisc.txt"
run_phase "E7_drift_SYNTHETIC" 600 phase_E7 1 "$OUT_DIR/E7_smoke_guard_check.log"
# Telemetry is required for M and L; a start failure under profile S (or S512) is recorded in
# profile_<P>.cgroup.txt / profile_<P>.failure.txt and reported by the analyzer, not hidden.
run_phase "E8_cgroups_S_M_L" "$(((E8_DUR + 180) * 4 + 120))" phase_E8 0 \
    "$OUT_DIR/E8/profile_S.cgroup.txt" "$OUT_DIR/E8/profile_M.cgroup.txt" "$OUT_DIR/E8/profile_L.cgroup.txt" \
    "$OUT_DIR/E8/telemetry_M.jsonl" "$OUT_DIR/E8/telemetry_L.jsonl"

# Results were written by root (sudo); give them back to the invoking user so analysis/cat work without sudo.
if [[ "$DRY_RUN" != "1" && -n "${SUDO_USER:-}" ]]; then
    chown -R "$SUDO_USER:$(id -gn "$SUDO_USER" 2>/dev/null || echo "$SUDO_USER")" "$OUT_DIR" 2>/dev/null || true
fi
echo "[DONE] Results saved to $OUT_DIR"
echo "Next: python3 scripts/analyze_linux_results.py '$OUT_DIR'"
