#!/usr/bin/env bash
# scripts/vm_after_pull.sh — One-Command Post-Pull Ubuntu VM Verification & 3x S6 Study (Prompt 11 Item 7).
#
# Usage on the Ubuntu VM after pulling `p11-linux-fixes`:
#   source .venv/bin/activate
#   sudo env "PATH=$PATH" bash scripts/vm_after_pull.sh
#
# Paste back:
#   1. results/verify/vm_after_pull_<timestamp>.txt
#   2. results/verify/REPORT.md
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_DIR"

# shellcheck source=scripts/lib_common.sh
source "$SCRIPT_DIR/lib_common.sh"

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "ERROR: scripts/vm_after_pull.sh must be executed on Linux (got $(uname -s))." >&2
    exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "ERROR: Must run as root preserving .venv PATH:" >&2
    echo "  sudo env \"PATH=\$PATH\" bash scripts/vm_after_pull.sh" >&2
    exit 1
fi

VERIFY_DIR="$REPO_DIR/results/verify"
EQUIV_DIR="$REPO_DIR/results/equivalence"
mkdir -p "$VERIFY_DIR" "$EQUIV_DIR"

TS="$(date -u +"%Y%m%d_%H%M%SZ")"
OUT_TXT="$VERIFY_DIR/vm_after_pull_${TS}.txt"
STAGE_SUMMARY_TSV="$VERIFY_DIR/.vm_after_pull_stages_${TS}.tsv"
rm -f "$STAGE_SUMMARY_TSV"

exec > >(tee -a "$OUT_TXT") 2>&1

echo "========================================================================"
echo " IPS Project — Post-Pull VM Verification (p13-complete / Prompt 15)"
echo " UTC Timestamp : $TS"
echo " Git HEAD      : $(git rev-parse HEAD 2>/dev/null || echo 'unknown')"
echo " Dirty Files   : $(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
echo " Kernel        : $(uname -srm)"
echo " Python        : $(python3 --version 2>&1)"
echo " Output File   : $OUT_TXT"
echo "========================================================================"

echo ""
echo ">>> [1/7] Running Linux preflight (scripts/linux_preflight.py)..."
python3 "$REPO_DIR/scripts/linux_preflight.py"
PREFLIGHT_RC=$?
if [[ $PREFLIGHT_RC -ne 0 ]]; then
    echo "ERROR: linux_preflight.py returned $PREFLIGHT_RC (NOT READY). Aborting."
    exit 1
fi

echo ""
echo ">>> [2/7] Running Python unit + property + static script suite (python -m pytest -q)..."
python3 -m pytest -q
PYTEST_RC=$?

echo ""
echo ">>> [3/7] Running network-namespace reference audit (tail -1)..."
python3 "$REPO_DIR/audit/check_netns_refs.py" | tail -n 1

echo ""
echo ">>> [4/7] Cleaning topology (scripts/topology.sh teardown)..."
bash "$REPO_DIR/scripts/topology.sh" teardown

echo ""
echo ">>> [5/7] Running kernel-live stages in order: S4 -> S6e -> S6c -> S6..."
ORDERED_STAGES=(S4 S6e S6c S6)
for stg in "${ORDERED_STAGES[@]}"; do
    t0=$(date +%s)
    bash "$REPO_DIR/scripts/verify_linux.sh" "$stg"
    t1=$(date +%s)
    elapsed="$((t1 - t0))s"
    row_line="$(grep -E "^\| ${stg} \|" "$VERIFY_DIR/REPORT.md" || true)"
    python3 - "$stg" "$elapsed" "$row_line" "$STAGE_SUMMARY_TSV" <<'PYEOF'
import re, sys
stg, elapsed, line, out_tsv = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
s_cls, status, note = "KERNEL-LIVE", "UNKNOWN", ""
parts = [p.strip() for p in line.strip().strip("|").split("|")]
if len(parts) >= 5:
    s_cls = parts[1].strip("`")
    status = parts[2].replace("*", "").strip()
    elapsed = parts[3] or elapsed
    note = parts[4]
with open(out_tsv, "a", encoding="utf-8") as f:
    f.write(f"{stg}\t{s_cls}\t{status}\t{elapsed}\t{note}\n")
PYEOF
done

# Consolidate S4, S6e, S6c, S6 into results/verify/REPORT.md so earlier stages are not overwritten by SKIP
python3 - "$STAGE_SUMMARY_TSV" "$VERIFY_DIR/REPORT.md" "$TS" <<'PYEOF'
import os, subprocess, sys
tsv_path, report_path, ts = sys.argv[1], sys.argv[2], sys.argv[3]
head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
dirty = len([ln for ln in subprocess.check_output(["git", "status", "--porcelain"], text=True).splitlines() if ln.strip()])
uname = subprocess.check_output(["uname", "-srm"], text=True).strip()
pyver = subprocess.check_output([sys.executable, "--version"], text=True).strip()
rows = []
with open(tsv_path, "r", encoding="utf-8") as f:
    for ln in f:
        if ln.strip():
            rows.append(ln.rstrip("\n").split("\t"))

lines = [
    "# Linux Verification Report (`scripts/vm_after_pull.sh` -> `S4, S6e, S6c, S6`)",
    "",
    f"- **Timestamp**: {ts}",
    f"- **Kernel / Host**: {uname}",
    f"- **Python Version**: {pyver}",
    f"- **Privilege / Sudo**: euid={os.geteuid()} (sudo_user={os.environ.get('SUDO_USER', 'none')})",
    f"- **Git Commit (`HEAD`)**: `{head}`",
    f"- **Dirty Files (`git status --porcelain | wc -l`)**: {dirty}",
    "- **Results Provenance**: Produced fresh by THIS `vm_after_pull.sh` run",
    "",
    "| Stage | Class | Status | Time | Summary |",
    "|-------|-------|--------|------|---------|",
]
for stg, s_cls, status, elapsed, note in rows:
    lines.append(f"| {stg} | `{s_cls}` | **{status}** | {elapsed} | {note} |")
lines.extend(
    [
        "",
        "> **IMPORTANT**: PASS in a PYTHON-UNIT or SYNTHETIC stage is NOT kernel evidence.",
        "",
    ]
)
with open(report_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
PYEOF

echo ""
echo ">>> [6/7] Running S6 (scripts/equivalence_test.sh) THREE times for diagnostics (timestamped, non-destructive)..."
for run_i in 1 2 3; do
    echo "--- [S6 Repeat ${run_i}/3] ---"
    bash "$REPO_DIR/scripts/equivalence_test.sh" || true
    for ext_f in report.md report.json diagnostics.json diagnostics.png mismatches.csv one_sided_flows.csv capture_meta.json; do
        if [[ -f "$EQUIV_DIR/$ext_f" ]]; then
            cp "$EQUIV_DIR/$ext_f" "$EQUIV_DIR/${TS}_run${run_i}.${ext_f}"
        fi
    done
done

echo ""
echo ">>> [7/7] Compact Stage Table & Side-by-Side 3x Equivalence Diagnostics Summary"
python3 - "$STAGE_SUMMARY_TSV" "$EQUIV_DIR" "$PYTEST_RC" "$TS" <<'PYEOF'
import csv, json, os, sys

tsv_path, equiv_dir, pytest_rc, ts_tag = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
print(f"\nPytest suite exit code: {pytest_rc}")
print("\n=== Stage Execution Summary (S4 -> S6e -> S6c -> S6) ===")
print(f"{'Stage':<8} | {'Class':<14} | {'Status':<14} | {'Seconds':<8}")
print("-" * 54)
with open(tsv_path, "r", encoding="utf-8") as f:
    for ln in f:
        if not ln.strip():
            continue
        stg, s_cls, status, elapsed, _note = ln.rstrip("\n").split("\t")
        print(f"{stg:<8} | {s_cls:<14} | {status:<14} | {elapsed:<8}")

runs = []
diags = []
mm_counts = []
for i in (1, 2, 3):
    rj = os.path.join(equiv_dir, f"{ts_tag}_run{i}.report.json")
    dj = os.path.join(equiv_dir, f"{ts_tag}_run{i}.diagnostics.json")
    mc = os.path.join(equiv_dir, f"{ts_tag}_run{i}.mismatches.csv")
    runs.append(json.load(open(rj, encoding="utf-8")) if os.path.exists(rj) else {})
    diags.append(json.load(open(dj, encoding="utf-8")) if os.path.exists(dj) else {})
    if os.path.exists(mc):
        with open(mc, encoding="utf-8") as mf:
            mm_counts.append(sum(1 for _ in csv.DictReader(mf)))
    else:
        mm_counts.append(None)

def iface_pkts_str(r):
    ci = r.get("capture_info") or {}
    pic = ci.get("per_interface_packet_counts") or {}
    if "lan" in pic or "wan" in pic:
        return f"{pic.get('lan', {}).get('raw_packets', 0)}/{pic.get('wan', {}).get('raw_packets', 0)}"
    if "legacy" in pic:
        return f"leg:{pic['legacy'].get('raw_packets', 0)}"
    return "N/A"

print(f"\n=== Side-by-Side S6 Equivalence Summary (3 Repeats, ts={ts_tag}) ===")
hdr = f"{'Metric':<38} | {'Run 1':<14} | {'Run 2':<14} | {'Run 3':<14} | {'Target':<12}"
print(hdr)
print("-" * len(hdr))
rows_spec = [
    ("Overall Pre-Registered Status", lambda r, d, m: "PASS" if r.get("passed") else ("FAIL" if r else "MISSING"), "PASS"),
    ("Capture Mode", lambda r, d, m: str(r.get("capture_mode", "N/A")), "ingress_both"),
    ("Per-Iface Raw Pkts (lan/wan)", lambda r, d, m: iface_pkts_str(r), "diag"),
    ("Offline Pcap Flows", lambda r, d, m: str(r.get("pcap_flow_count", "N/A")), ">= 40"),
    ("Kernel EARLY_FLOW Events", lambda r, d, m: str(r.get("kernel_event_count", "N/A")), "> 0"),
    ("Matched Canonical Events", lambda r, d, m: str(r.get("matched_flows", "N/A")), "> 0"),
    ("sizes Exact Match (%)", lambda r, d, m: f"{r['size_exact_match_rate']*100:.2f}%" if "size_exact_match_rate" in r else "N/A", "100.00%"),
    ("dirs Exact Match (%)", lambda r, d, m: f"{r['dir_exact_match_rate']*100:.2f}%" if "dir_exact_match_rate" in r else "N/A", "100.00%"),
    ("Mismatches (mismatches.csv)", lambda r, d, m: str(m) if m is not None else str(d.get("size_dir_mismatch_count", "N/A")), "0"),
    ("One-Sided Flows (kern/pcap)", lambda r, d, m: f"{d.get('kernel_only_flow_count', 0)}/{d.get('pcap_only_flow_count', 0)}" if d else "N/A", "0/0"),
    ("|IAT_k - IAT_p| p50 (us)", lambda r, d, m: f"{r['iat_diff_p50_us']:.2f}" if "iat_diff_p50_us" in r else "N/A", "< 200 us"),
    ("|IAT_k - IAT_p| p95 (us)", lambda r, d, m: f"{r['iat_diff_p95_us']:.2f}" if "iat_diff_p95_us" in r else "N/A", "< 500 us"),
    ("|IAT_k - IAT_p| p99 (us)", lambda r, d, m: f"{r['iat_diff_p99_us']:.2f}" if "iat_diff_p99_us" in r else "N/A", "< 1000 us"),
    ("Max Feature Vec Diff (primary)", lambda r, d, m: f"{r['feature_vec_max_abs_diff']:.6f}" if "feature_vec_max_abs_diff" in r else "N/A", "< 0.05"),
    ("Secondary Max Diff (IAT >= 100us)", lambda r, d, m: f"{r['secondary_log_iat_max_diff_ge_100us']:.6f}" if "secondary_log_iat_max_diff_ge_100us" in r else "N/A", "exploratory"),
    ("First-Pkt Disagreements", lambda r, d, m: str(d.get("first_packet_disagreement_count", "N/A")), "0"),
    ("<100us Bin Max |d log_iat|", lambda r, d, m: f"{d.get('magnitude_bins', {}).get('<100us', {}).get('log_feat_diff_max', 0.0):.6f}" if d else "N/A", "diag"),
    (">10ms Bin Max |d log_iat|", lambda r, d, m: f"{d.get('magnitude_bins', {}).get('>10ms', {}).get('log_feat_diff_max', 0.0):.6f}" if d else "N/A", "diag"),
    ("Diagnostic Flags", lambda r, d, m: ",".join(d.get("flags", [])) or "none" if d else "N/A", "diag"),
]
for label, fn, target in rows_spec:
    c1, c2, c3 = fn(runs[0], diags[0], mm_counts[0]), fn(runs[1], diags[1], mm_counts[1]), fn(runs[2], diags[2], mm_counts[2])
    print(f"{label:<38} | {c1:<14} | {c2:<14} | {c3:<14} | {target:<12}")
PYEOF

rm -f "$STAGE_SUMMARY_TSV"
bash "$REPO_DIR/scripts/topology.sh" teardown >/dev/null 2>&1 || true

echo ""
echo "========================================================================"
echo "[+] VM post-pull verification complete!"
echo "[+] Paste back these exact files (timestamped runs preserved under $EQUIV_DIR):"
echo "    1. $OUT_TXT"
echo "    2. $VERIFY_DIR/REPORT.md"
echo "    3. $EQUIV_DIR/${TS}_run3.diagnostics.json"
echo "    4. $EQUIV_DIR/${TS}_run3.mismatches.csv"
echo "    5. $EQUIV_DIR/${TS}_run3.capture_meta.json"
echo "    6. $EQUIV_DIR/${TS}_run3.report.md"
echo "========================================================================"
