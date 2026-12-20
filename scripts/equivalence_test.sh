#!/usr/bin/env bash
# scripts/equivalence_test.sh — Live >=40-flow Kernel-vs-Offline Equivalence Test (N6, WP6, Prompt 15).
#
# Runs on Linux inside the network namespace testbed:
#   1. Starts TLS server on srv (10.0.2.10:${TLS_PORT})
#   2. Attaches ips.engine in observe mode on BOTH v-lan-gw and v-wan-gw logging EARLY_FLOW events to JSONL
#   3. Captures INGRESS ONLY (-Q in) on both XDP interfaces (v-lan-gw -> lan_in.pcap, v-wan-gw -> wan_in.pcap)
#      using --immediate-mode, -U, and --time-stamp-precision=nano (default: TS_CAPTURE=ingress_both);
#      set TS_CAPTURE=legacy for the prior single-interface both-directions v-lan-gw capture.
#   4. Loops generator waves at --time-scale 0.005 until 45 completed connections or a hard cap of 60 s
#   5. Compares merged offline pcap flows vs kernel EARLY_FLOW events via ips/eval/equivalence.py
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=scripts/lib_common.sh
source "$SCRIPT_DIR/lib_common.sh"
OUT_DIR="$REPO_DIR/results/equivalence"
TS_MODE="${TS_MODE:-nano}"
TS_CAPTURE="${TS_CAPTURE:-ingress_both}"
TARGET_CONNS=45
HARD_CAP_S=60

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ts-mode) TS_MODE="$2"; shift 2 ;;
        --capture-mode) TS_CAPTURE="$2"; shift 2 ;;
        --target-conns) TARGET_CONNS="$2"; shift 2 ;;
        --hard-cap) HARD_CAP_S="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done
if [[ "$TS_CAPTURE" != "ingress_both" && "$TS_CAPTURE" != "legacy" ]]; then
    echo "ERROR: TS_CAPTURE must be 'ingress_both' or 'legacy' (got: ${TS_CAPTURE})" >&2
    exit 1
fi
mkdir -p "$OUT_DIR"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: scripts/equivalence_test.sh requires root on Linux." >&2
    exit 1
fi

RUN_TS="$(date -u +"%Y%m%d_%H%M%SZ")"
bash "$REPO_DIR/scripts/gen_certs.sh"
bash "$REPO_DIR/scripts/topology.sh" create

# Disable NIC offloading on virtual gateway interfaces so XDP and tcpdump observe identical L2/L3 packets
ethtool -K v-lan-gw gro off gso off tso off 2>/dev/null || true
ethtool -K v-wan-gw gro off gso off tso off 2>/dev/null || true

PCAP_FILE="$OUT_DIR/equiv_capture.pcap"
PCAP_LAN="$OUT_DIR/lan_in.pcap"
PCAP_WAN="$OUT_DIR/wan_in.pcap"
EVENTS_FILE="$OUT_DIR/equiv_events.jsonl"
META_FILE="$OUT_DIR/capture_meta.json"
TLS_LOG="$OUT_DIR/tls_server.log"
ENGINE_LOG="$OUT_DIR/engine.log"
TCPDUMP_LOG="$OUT_DIR/tcpdump.log"
TCPDUMP_LAN_LOG="$OUT_DIR/tcpdump_lan.log"
TCPDUMP_WAN_LOG="$OUT_DIR/tcpdump_wan.log"
rm -f "$PCAP_FILE" "$PCAP_LAN" "$PCAP_WAN" "$EVENTS_FILE" "$META_FILE" \
    "$TLS_LOG" "$ENGINE_LOG" "$TCPDUMP_LOG" "$TCPDUMP_LAN_LOG" "$TCPDUMP_WAN_LOG" "$OUT_DIR"/gen_*.log

TCPDUMP_PIDS=()
cleanup() {
    for tpid in "${TCPDUMP_PIDS[@]:-}"; do
        [[ -n "$tpid" ]] && kill -INT "$tpid" 2>/dev/null || true
    done
    kill $(jobs -p) 2>/dev/null || true
}
trap cleanup EXIT

wait_bounded() {
    local pid="$1"
    local max_iters="$2"
    for _ in $(seq 1 "$max_iters"); do
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.25
    done
    kill -TERM "$pid" 2>/dev/null || true
    sleep 0.5
    kill -KILL "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

echo "[*] Starting TLS server in srv namespace (10.0.2.10:${TLS_PORT})..."
ip netns exec srv python3 "$REPO_DIR/traffic/tls_server.py" >"$TLS_LOG" 2>&1 &
sleep 1

ENGINE_DURATION="$((HARD_CAP_S + 20))"
echo "[*] Starting IPS engine in observe mode on host gateway (duration=${ENGINE_DURATION}s)..."
python3 -m ips.engine \
    --config "$REPO_DIR/configs/system.yaml" \
    --mode observe \
    --events-out "$EVENTS_FILE" \
    --duration "$ENGINE_DURATION" >"$ENGINE_LOG" 2>&1 &
ENGINE_PID=$!

READY=0
for _ in $(seq 1 180); do
    if [[ -f "$EVENTS_FILE" ]]; then
        READY=1
        break
    fi
    if ! kill -0 "$ENGINE_PID" 2>/dev/null; then
        echo "ERROR: IPS engine exited before becoming ready:" >&2
        cat "$ENGINE_LOG" >&2 || true
        exit 1
    fi
    sleep 0.25
done
if [[ "$READY" -ne 1 ]]; then
    echo "ERROR: Timed out waiting for IPS engine readiness ($EVENTS_FILE):" >&2
    cat "$ENGINE_LOG" >&2 || true
    exit 1
fi

LAN_IFINDEX="$(cat /sys/class/net/v-lan-gw/ifindex 2>/dev/null || echo 0)"
WAN_IFINDEX="$(cat /sys/class/net/v-wan-gw/ifindex 2>/dev/null || echo 0)"
TCPDUMP_VER="$(tcpdump --version 2>&1 || true)"
TCPDUMP_J_LAN="$(tcpdump -J -i v-lan-gw 2>&1 || true)"
TCPDUMP_J_WAN="$(tcpdump -J -i v-wan-gw 2>&1 || true)"

TS_J_LAN_ARGS=()
TS_J_WAN_ARGS=()
if [[ "$TS_MODE" == "nano_unsynced" ]]; then
    if printf '%s\n' "$TCPDUMP_J_LAN" | grep -qw "adapter_unsynced"; then
        TS_J_LAN_ARGS=(-j adapter_unsynced)
    else
        echo "[!] adapter_unsynced unsupported on v-lan-gw; using --time-stamp-precision=nano"
    fi
    if printf '%s\n' "$TCPDUMP_J_WAN" | grep -qw "adapter_unsynced"; then
        TS_J_WAN_ARGS=(-j adapter_unsynced)
    else
        echo "[!] adapter_unsynced unsupported on v-wan-gw; using --time-stamp-precision=nano"
    fi
fi

TCPDUMP_CMDS=()
if [[ "$TS_CAPTURE" == "legacy" ]]; then
    echo "[*] Starting LEGACY single-interface tcpdump on v-lan-gw (both directions, tcp port ${TLS_PORT}, ts_mode=${TS_MODE})..."
    TCPDUMP_CMDS+=("tcpdump --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[*]:-} -i v-lan-gw -n -U -w $PCAP_FILE 'tcp port ${TLS_PORT}'")
    tcpdump --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" >"$TCPDUMP_LOG" 2>&1 &
    TCPDUMP_PIDS+=("$!")
else
    echo "[*] Starting INGRESS-ONLY (-Q in) tcpdump on v-lan-gw (ifindex=${LAN_IFINDEX}) and v-wan-gw (ifindex=${WAN_IFINDEX}), tcp port ${TLS_PORT}, ts_mode=${TS_MODE}..."
    TCPDUMP_CMDS+=("tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[*]:-} -i v-lan-gw -n -U -w $PCAP_LAN 'tcp port ${TLS_PORT}'")
    TCPDUMP_CMDS+=("tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_WAN_ARGS[*]:-} -i v-wan-gw -n -U -w $PCAP_WAN 'tcp port ${TLS_PORT}'")
    tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_LAN_ARGS[@]+"${TS_J_LAN_ARGS[@]}"} -i v-lan-gw -n -U -w "$PCAP_LAN" "tcp port ${TLS_PORT}" >"$TCPDUMP_LAN_LOG" 2>&1 &
    TCPDUMP_LAN_PID=$!
    tcpdump -Q in --immediate-mode --time-stamp-precision=nano ${TS_J_WAN_ARGS[@]+"${TS_J_WAN_ARGS[@]}"} -i v-wan-gw -n -U -w "$PCAP_WAN" "tcp port ${TLS_PORT}" >"$TCPDUMP_WAN_LOG" 2>&1 &
    TCPDUMP_WAN_PID=$!
    TCPDUMP_PIDS+=("$TCPDUMP_LAN_PID" "$TCPDUMP_WAN_PID")
fi
sleep 0.5

# Fail fast if -Q in is unsupported or any tcpdump exited early (never fall back silently to both-directions)
for tpid in "${TCPDUMP_PIDS[@]}"; do
    if ! kill -0 "$tpid" 2>/dev/null; then
        echo "ERROR: tcpdump process ($tpid) exited prematurely under TS_CAPTURE=${TS_CAPTURE} (do NOT fall back silently):" >&2
        cat "$TCPDUMP_LOG" "$TCPDUMP_LAN_LOG" "$TCPDUMP_WAN_LOG" 2>/dev/null >&2 || true
        exit 2
    fi
done

python3 - "$META_FILE" "$TS_CAPTURE" "$TS_MODE" "$LAN_IFINDEX" "$WAN_IFINDEX" "$RUN_TS" "$TCPDUMP_VER" "$TCPDUMP_J_LAN" "$TCPDUMP_J_WAN" "$REPO_DIR" "${TCPDUMP_CMDS[@]}" <<'PYEOF'
import json, platform, subprocess, sys
meta_path, ts_cap, ts_mode, lan_if, wan_if, run_ts, td_ver, td_j_lan, td_j_wan, repo_dir = sys.argv[1:11]
cmds = sys.argv[11:]
try:
    commit = subprocess.check_output(["git", "-C", repo_dir, "rev-parse", "HEAD"], text=True).strip()
except Exception:
    commit = "unknown"
payload = {
    "utc_timestamp": run_ts,
    "git_commit": commit,
    "kernel_version": platform.platform(),
    "uname": " ".join(platform.uname()),
    "TS_CAPTURE": ts_cap,
    "TS_MODE": ts_mode,
    "interfaces": ["v-lan-gw"] if ts_cap == "legacy" else ["v-lan-gw", "v-wan-gw"],
    "lan_ifindex": int(lan_if),
    "wan_ifindex": int(wan_if),
    "tcpdump_version": td_ver.strip(),
    "tcpdump_J_v_lan_gw": td_j_lan.strip(),
    "tcpdump_J_v_wan_gw": td_j_wan.strip(),
    "tcpdump_commands": cmds,
}
with open(meta_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
PYEOF

count_completed_conns() {
    python3 - "$OUT_DIR" <<'PYEOF'
import glob, os, re, sys
total = 0
for p in sorted(glob.glob(os.path.join(sys.argv[1], "gen_*.log"))):
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        txt = f.read()
    m_comp = list(re.finditer(r"completed_connections=(\d+)", txt))
    if m_comp:
        for m in m_comp:
            total += int(m.group(1))
    else:
        for m in re.finditer(r"EXIT:\s*msgs=\d+\s+connections=(\d+)", txt):
            total += int(m.group(1))
print(total)
PYEOF
}

echo "[*] Generating short TLS flows until ${TARGET_CONNS} completed connections or hard cap of ${HARD_CAP_S}s (--time-scale 0.005)..."
# --time-scale 0.005 is justified by REAL Windows loopback measurement against traffic/tls_server.py
# (57 TLS connections in 18.02s; each full 8-msg echo connection produces >= 19 TCP payload packets so k=4/8/16 fire).
LOOP_START="$(date +%s)"
COMPLETED_CONNS=0
WAVE=0

while (( COMPLETED_CONNS < TARGET_CONNS )); do
    NOW_S="$(date +%s)"
    ELAPSED_S="$((NOW_S - LOOP_START))"
    if (( ELAPSED_S >= HARD_CAP_S )); then
        break
    fi
    REMAINING_S="$((HARD_CAP_S - ELAPSED_S))"
    if (( REMAINING_S < 2 )); then
        break
    fi

    WAVE="$((WAVE + 1))"
    NEED="$((TARGET_CONNS - COMPLETED_CONNS))"
    SENSOR_NEED="$(((NEED * 2 + 2) / 3))"
    PLUG_NEED="$((NEED - SENSOR_NEED))"
    WAVE_TIMEOUT="$((REMAINING_S + 5))"
    WAVE_MAX_RT="$((REMAINING_S + 3))"

    GEN_PIDS=()
    if (( SENSOR_NEED > 0 )); then
        timeout -k 2 "$WAVE_TIMEOUT" ip netns exec sensor-01 python3 "$REPO_DIR/traffic/benign_iot_generator.py" \
            --device-from-config sensor-01 \
            --legacy-echo \
            --connection reconnect \
            --max-msgs-per-conn 8 \
            --max-connections "$SENSOR_NEED" \
            --time-scale 0.005 \
            --duration "$REMAINING_S" \
            --max-runtime "$WAVE_MAX_RT" >"$OUT_DIR/gen_sensor-01_w${WAVE}.log" 2>&1 &
        GEN_PIDS+=("$!")
    fi
    if (( PLUG_NEED > 0 )); then
        timeout -k 2 "$WAVE_TIMEOUT" ip netns exec plug-01 python3 "$REPO_DIR/traffic/benign_iot_generator.py" \
            --device-from-config plug-01 \
            --legacy-echo \
            --connection reconnect \
            --max-msgs-per-conn 8 \
            --max-connections "$PLUG_NEED" \
            --time-scale 0.005 \
            --duration "$REMAINING_S" \
            --max-runtime "$WAVE_MAX_RT" >"$OUT_DIR/gen_plug-01_w${WAVE}.log" 2>&1 &
        GEN_PIDS+=("$!")
    fi

    for gpid in "${GEN_PIDS[@]}"; do
        wait_bounded "$gpid" "$(((REMAINING_S + 6) * 4))"
    done

    COMPLETED_CONNS="$(count_completed_conns)"
    NOW_S="$(date +%s)"
    ELAPSED_S="$((NOW_S - LOOP_START))"
    echo "[*] Wave ${WAVE} done: completed_connections=${COMPLETED_CONNS}/${TARGET_CONNS} elapsed=${ELAPSED_S}s/${HARD_CAP_S}s"
    if (( WAVE >= 6 )); then
        break
    fi
done

if (( COMPLETED_CONNS < TARGET_CONNS )); then
    echo "WARNING: Hard cap (${HARD_CAP_S}s) reached with only ${COMPLETED_CONNS}/${TARGET_CONNS} completed connections (flows will NOT be padded or duplicated)." >&2
fi

# Allow final FIN frames and ring-buffer events to drain cleanly before stopping engine then tcpdump
sleep 1
kill -INT "$ENGINE_PID" 2>/dev/null || true
wait_bounded "$ENGINE_PID" 40

sleep 0.5
for tpid in "${TCPDUMP_PIDS[@]}"; do
    kill -INT "$tpid" 2>/dev/null || true
    wait_bounded "$tpid" 24
done
sleep 0.5

check_pcap_nonempty() {
    local pfile="$1"
    local min_pkts="$2"
    if [[ ! -f "$pfile" ]]; then
        echo "EMPTY CAPTURE (check filter/interface): $pfile missing" >&2
        exit 2
    fi
    local pbytes pkt_cnt
    pbytes="$(wc -c < "$pfile" | tr -d ' ')"
    pkt_cnt="$(tcpdump -nn -r "$pfile" 2>/dev/null | wc -l | tr -d ' ')"
    if [[ "$pbytes" -le 24 || "$pkt_cnt" -lt "$min_pkts" ]]; then
        echo "EMPTY CAPTURE (check filter/interface): file=${pfile} bytes=${pbytes} packets=${pkt_cnt} (expected >24B and >=${min_pkts} packets)" >&2
        exit 2
    fi
    printf '%s\n' "$pkt_cnt"
}

GEN_CONNS="$COMPLETED_CONNS"
LAN_PKTS=0
WAN_PKTS=0
LEGACY_PKTS=0
echo "[*] Running ips/eval/equivalence.py (--early-n 16, TS_CAPTURE=${TS_CAPTURE})..."
if [[ "$TS_CAPTURE" == "legacy" ]]; then
    LEGACY_PKTS="$(check_pcap_nonempty "$PCAP_FILE" 20)"
    set +e
    python3 "$REPO_DIR/ips/eval/equivalence.py" \
        --pcap "$PCAP_FILE" \
        --lan-ifindex "$LAN_IFINDEX" \
        --wan-ifindex "$WAN_IFINDEX" \
        --capture-mode legacy \
        --min-flows 40 \
        --events "$EVENTS_FILE" \
        --early-n 16 \
        --out "$OUT_DIR/report.md"
    EQ_RC=$?
    set -e
else
    LAN_PKTS="$(check_pcap_nonempty "$PCAP_LAN" 10)"
    WAN_PKTS="$(check_pcap_nonempty "$PCAP_WAN" 10)"
    set +e
    python3 "$REPO_DIR/ips/eval/equivalence.py" \
        --pcap "$PCAP_LAN" \
        --pcap "$PCAP_WAN" \
        --lan-ifindex "$LAN_IFINDEX" \
        --wan-ifindex "$WAN_IFINDEX" \
        --capture-mode ingress_both \
        --min-flows 40 \
        --events "$EVENTS_FILE" \
        --early-n 16 \
        --out "$OUT_DIR/report.md"
    EQ_RC=$?
    set -e
fi

if [[ -f "$OUT_DIR/report.json" ]]; then
    python3 - "$OUT_DIR/report.json" "$GEN_CONNS" "$TS_CAPTURE" "$LAN_PKTS" "$WAN_PKTS" "$LEGACY_PKTS" <<'PYEOF'
import json, sys
rj, gen_c, cap_mode, lan_p, wan_p, leg_p = sys.argv[1:7]
with open(rj, "r", encoding="utf-8") as f:
    m = json.load(f)
pkt_part = f"legacy_packets={leg_p}" if cap_mode == "legacy" else f"lan_in_packets={lan_p} wan_in_packets={wan_p}"
print(
    f"[+] S6 COUNTS: generator_connections={gen_c} "
    f"capture_mode={cap_mode} {pkt_part} "
    f"pcap_flows={m.get('pcap_flow_count', 0)} "
    f"kernel_events={m.get('kernel_event_count', 0)} "
    f"matched={m.get('matched_flows', 0)}"
)
PYEOF
fi

# Preserve timestamped snapshot so repeated runs do not overwrite older artifacts
ARCHIVE_DIR="$OUT_DIR/run_${RUN_TS}_${TS_CAPTURE}"
mkdir -p "$ARCHIVE_DIR"
for fn in report.md report.json diagnostics.json diagnostics.png mismatches.csv one_sided_flows.csv capture_meta.json; do
    if [[ -f "$OUT_DIR/$fn" ]]; then
        cp "$OUT_DIR/$fn" "$ARCHIVE_DIR/$fn"
    fi
done

exit "$EQ_RC"
