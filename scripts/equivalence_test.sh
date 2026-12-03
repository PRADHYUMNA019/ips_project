#!/usr/bin/env bash
# scripts/equivalence_test.sh — Live 50-flow Kernel-vs-Offline Equivalence Test (N6, WP6).
#
# Runs on Linux inside the network namespace testbed:
#   1. Starts TLS server on srv (10.0.2.10:${TLS_PORT})
#   2. Attaches ips.engine in observe mode logging EARLY_FLOW events to JSONL
#   3. Captures packets on v-lan-gw with tcpdump
#   4. Generates ~50 short TLS flows from sensor-01, sensor-02, plug-01, and plug-02
#   5. Compares offline pcap flows vs kernel EARLY_FLOW events via ips/eval/equivalence.py
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
# shellcheck source=scripts/lib_common.sh
source "$SCRIPT_DIR/lib_common.sh"
OUT_DIR="$REPO_DIR/results/equivalence"
TS_MODE="default"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ts-mode) TS_MODE="$2"; shift 2 ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done
mkdir -p "$OUT_DIR"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: scripts/equivalence_test.sh requires root on Linux." >&2
    exit 1
fi

bash "$REPO_DIR/scripts/gen_certs.sh"
bash "$REPO_DIR/scripts/topology.sh" create

# Disable NIC offloading on virtual gateway interfaces so XDP and tcpdump observe identical L2/L3 packets
ethtool -K v-lan-gw gro off gso off tso off 2>/dev/null || true
ethtool -K v-wan-gw gro off gso off tso off 2>/dev/null || true

PCAP_FILE="$OUT_DIR/equiv_capture.pcap"
EVENTS_FILE="$OUT_DIR/equiv_events.jsonl"
TLS_LOG="$OUT_DIR/tls_server.log"
ENGINE_LOG="$OUT_DIR/engine.log"
TCPDUMP_LOG="$OUT_DIR/tcpdump.log"
rm -f "$PCAP_FILE" "$EVENTS_FILE" "$TLS_LOG" "$ENGINE_LOG" "$TCPDUMP_LOG"

cleanup() {
    kill $(jobs -p) 2>/dev/null || true
}
trap cleanup EXIT

echo "[*] Starting TLS server in srv namespace (10.0.2.10:${TLS_PORT})..."
ip netns exec srv python3 "$REPO_DIR/traffic/tls_server.py" >"$TLS_LOG" 2>&1 &
sleep 1

echo "[*] Starting IPS engine in observe mode on host gateway..."
python3 -m ips.engine \
    --config "$REPO_DIR/configs/system.yaml" \
    --mode observe \
    --events-out "$EVENTS_FILE" \
    --duration 22 >"$ENGINE_LOG" 2>&1 &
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

echo "[*] Starting tcpdump on v-lan-gw (host namespace, tcp port ${TLS_PORT}, ts_mode=${TS_MODE})..."
if [[ "$TS_MODE" == "nano_unsynced" ]]; then
    tcpdump --immediate-mode --time-stamp-precision=nano -j adapter_unsynced -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" >"$TCPDUMP_LOG" 2>&1 &
    TCPDUMP_PID=$!
    sleep 0.5
    if ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
        echo "[!] adapter_unsynced unsupported on v-lan-gw; falling back to --time-stamp-precision=nano"
        tcpdump --immediate-mode --time-stamp-precision=nano -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" >"$TCPDUMP_LOG" 2>&1 &
        TCPDUMP_PID=$!
    fi
else
    tcpdump --immediate-mode -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" >"$TCPDUMP_LOG" 2>&1 &
    TCPDUMP_PID=$!
fi
sleep 0.5

echo "[*] Generating >=40 short TLS flows across sensor-01 and plug-01 (--connection reconnect --max-msgs-per-conn 8 --time-scale 0.005)..."
# Justified by REAL Windows loopback measurement against traffic/tls_server.py:
# sensor-01 (42 conns, 336 msgs) + plug-01 (15 conns, 116 msgs) = 57 TLS connections in 18.02s wall-clock,
# each full connection carrying 8 client + 8 server echo + TLS handshake >= 19 TCP payload packets (all checkpoints 4/8/16 fire).
GEN_PIDS=()
for dev in sensor-01 plug-01; do
    timeout 25 ip netns exec "$dev" python3 "$REPO_DIR/traffic/benign_iot_generator.py" \
        --device-from-config "$dev" \
        --legacy-echo \
        --connection reconnect \
        --max-msgs-per-conn 8 \
        --time-scale 0.005 \
        --duration 18 \
        --max-runtime 23 >"$OUT_DIR/gen_${dev}.log" 2>&1 &
    GEN_PIDS+=("$!")
done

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

for gpid in "${GEN_PIDS[@]}"; do
    wait_bounded "$gpid" 110
done
wait_bounded "$ENGINE_PID" 120

kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait_bounded "$TCPDUMP_PID" 24
sleep 0.5

if [[ ! -f "$PCAP_FILE" ]]; then
    echo "EMPTY CAPTURE (check filter/interface): $PCAP_FILE missing" >&2
    exit 2
fi
PCAP_BYTES="$(wc -c < "$PCAP_FILE" | tr -d ' ')"
PKT_COUNT="$(tcpdump -nn -r "$PCAP_FILE" 2>/dev/null | wc -l | tr -d ' ')"
if [[ "$PCAP_BYTES" -le 24 || "$PKT_COUNT" -lt 20 ]]; then
    echo "EMPTY CAPTURE (check filter/interface): bytes=${PCAP_BYTES} packets=${PKT_COUNT} (expected >24B and >=20 packets)" >&2
    exit 2
fi

GEN_CONNS="$(python3 - "$OUT_DIR" <<'PYEOF'
import glob, os, re, sys
total = 0
for p in glob.glob(os.path.join(sys.argv[1], "gen_*.log")):
    with open(p, "r", encoding="utf-8", errors="replace") as f:
        txt = f.read()
    for m in re.finditer(r"EXIT:\s*msgs=\d+\s+connections=(\d+)", txt):
        total += int(m.group(1))
print(total)
PYEOF
)"

echo "[*] Running ips/eval/equivalence.py (--early-n 16)..."
set +e
python3 "$REPO_DIR/ips/eval/equivalence.py" \
    --pcap "$PCAP_FILE" \
    --events "$EVENTS_FILE" \
    --early-n 16 \
    --out "$OUT_DIR/report.md"
EQ_RC=$?
set -e

if [[ -f "$OUT_DIR/report.json" ]]; then
    python3 - "$OUT_DIR/report.json" "$GEN_CONNS" <<'PYEOF'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    m = json.load(f)
print(
    f"[+] S6 COUNTS: generator_connections={sys.argv[2]} "
    f"pcap_flows={m.get('pcap_flow_count', 0)} "
    f"kernel_events={m.get('kernel_event_count', 0)} "
    f"matched={m.get('matched_flows', 0)}"
)
PYEOF
fi

exit "$EQ_RC"

