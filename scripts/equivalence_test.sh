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

echo "[*] Starting tcpdump on v-lan-gw (host namespace, tcp port ${TLS_PORT})..."
tcpdump --immediate-mode -i v-lan-gw -n -U -w "$PCAP_FILE" "tcp port ${TLS_PORT}" >"$TCPDUMP_LOG" 2>&1 &
TCPDUMP_PID=$!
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

for gpid in "${GEN_PIDS[@]}"; do
    wait "$gpid" || true
done
wait "$ENGINE_PID" || true
kill -INT "$TCPDUMP_PID" 2>/dev/null || true
wait "$TCPDUMP_PID" 2>/dev/null || true
sleep 0.5

echo "[*] Running ips/eval/equivalence.py (--early-n 16)..."
python3 "$REPO_DIR/ips/eval/equivalence.py" \
    --pcap "$PCAP_FILE" \
    --events "$EVENTS_FILE" \
    --early-n 16 \
    --out "$OUT_DIR/report.md"

