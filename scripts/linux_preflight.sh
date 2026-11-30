#!/usr/bin/env bash
# scripts/linux_preflight.sh — Shell wrapper for Prompt 7 Ubuntu VM preflight check (Prompt 10 §8.2)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "=== Prompt 7 Linux / XDP Pre-Flight Check ==="
uname -a || true
if command -v python3 >/dev/null 2>&1; then
    PY_BIN="python3"
else
    PY_BIN="python"
fi

if [[ -n "${VIRTUAL_ENV:-}" && -x "${VIRTUAL_ENV}/bin/python" ]]; then
    PY_BIN="${VIRTUAL_ENV}/bin/python"
fi

"${PY_BIN}" "${REPO_ROOT}/scripts/linux_preflight.py" "$@"
exit $?
