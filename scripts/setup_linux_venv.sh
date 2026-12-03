#!/usr/bin/env bash
# scripts/setup_linux_venv.sh — One-shot Ubuntu VM virtualenv & binary-wheel setup (Prompt 11 Item 5a).
#
# Creates `.venv` with `--system-site-packages` (so apt `python3-bpfcc` is visible),
# installs `requirements-linux.txt` using `--only-binary=:all:` (no Cython/pandas source build),
# verifies `bcc` + ML runtime imports, and prints exact next steps.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
VENV_DIR="$REPO_DIR/.venv"

echo "[*] Creating/updating virtualenv at $VENV_DIR with --system-site-packages..."
python3 -m venv --system-site-packages "$VENV_DIR"

if ! grep -qi "include-system-site-packages *= *true" "$VENV_DIR/pyvenv.cfg"; then
    echo "ERROR: $VENV_DIR/pyvenv.cfg does not have include-system-site-packages = true" >&2
    exit 1
fi

echo "[*] Upgrading pip and installing binary wheels from requirements-linux.txt..."
"$VENV_DIR/bin/python" -m pip install --upgrade pip
"$VENV_DIR/bin/python" -m pip install --only-binary=:all: -r "$REPO_DIR/requirements-linux.txt"

echo "[*] Checking Python runtime & APT python3-bpfcc (bcc) import..."
"$VENV_DIR/bin/python" -c "
import yaml, numpy, pandas, scipy, sklearn, torch, onnx, onnxruntime, river, dpkt, cryptography, pytest
print('[+] Core ML/packet/test wheels OK')
try:
    import bcc
    print('[+] APT python3-bpfcc (bcc) import OK:', getattr(bcc, '__file__', 'loaded'))
except ImportError as exc:
    raise SystemExit(
        'ERROR: Python module bcc not found in .venv! Install APT package first:\n'
        '  sudo apt-get update && sudo apt-get install -y python3-bpfcc bpfcc-tools linux-headers-$(uname -r)'
    ) from exc
"

cat <<'EOF'

[+] Linux virtualenv ready! Next commands:
  1. Activate venv:
       source .venv/bin/activate
  2. Run Linux preflight gate as root using .venv Python:
       sudo .venv/bin/python scripts/linux_preflight.py
  3. Run unit tests:
       .venv/bin/python -m pytest -q
  4. Run staged Linux verification (preserving .venv on PATH under sudo):
       sudo env "PATH=$PWD/.venv/bin:$PATH" bash scripts/verify_linux.sh
EOF
