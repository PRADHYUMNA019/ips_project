#!/usr/bin/env bash
# VM captures for docs/PREREG_ENFORCEMENT.md and docs/PREREG_SITE_TRAINING.md. Training happens later, off the VM.
#   bash scripts/run_items_1_2.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" -ne 0 ] || { echo "Run without sudo; the script asks for it when needed."; exit 1; }
[ -f results/replay/profiles.json ] || { echo "results/replay/profiles.json is missing (scripts/export_replay_profiles.py)"; exit 1; }
[ ! -e results/site ] || { echo "results/site already exists; move it away first so runs are not mixed"; exit 1; }
sudo -v
# keep sudo alive so a long step is not followed by a password prompt nobody is there to answer
( while sleep 60; do sudo -n -v 2>/dev/null || true; done ) &
keepalive=$!
trap 'kill "$keepalive" 2>/dev/null || true' EXIT
mkdir -p results/enforcement  # created by you, not by root
as_root() { sudo env "PATH=$PATH" python3 "$@"; }

echo "== 1/4 short check of the enforcement measurement (about 1-2 minutes)"
rm -rf /tmp/enf_smoke
as_root scripts/run_enforcement_leakage.py --limit 40 --out /tmp/enf_smoke
python3 scripts/analyze_enforcement_leakage.py /tmp/enf_smoke

echo "== 2/4 enforcement measurement, all flows"
python3 scripts/run_enforcement_leakage.py --estimate
stamp=$(date -u +%Y%m%dT%H%M%SZ)
as_root scripts/run_enforcement_leakage.py --out "results/enforcement/$stamp"
python3 scripts/analyze_enforcement_leakage.py "results/enforcement/$stamp"

echo "== 3/4 captures for site training"
mkdir -p results/site  # only now, so a failure in steps 1-2 does not block a rerun
as_root scripts/run_live_detection.py --only L1 L3 --out results/site/train
python3 scripts/check_site_captures.py results/site/train/L1/rep2_events.jsonl results/site/train/L1/rep3_events.jsonl \
  || echo "WARNING: not enough calibration flows; keep this output and capture more benign traffic before training"

echo "== 4/4 captures for testing it"
as_root scripts/run_live_detection.py --only L1 L3 --out results/site/test

git add -f "results/enforcement/$stamp" results/site
echo "== done. Now run:"
echo '   git commit -m "evidence: enforcement leakage and site captures" && git pull --rebase --autostash && git push'
