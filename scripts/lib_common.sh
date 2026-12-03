#!/usr/bin/env bash
# scripts/lib_common.sh — Shared configuration loader for Linux testbed scripts (Prompt 11 Item 1b).
# Exports TLS_PORT, HTTPS_PORT, and EARLY_N from configs/system.yaml so scripts never hard-code ports.

_LIB_COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_LIB_REPO_DIR="$(cd "$_LIB_COMMON_DIR/.." && pwd)"

eval "$(python3 - "$_LIB_REPO_DIR/configs/system.yaml" <<'PYEOF'
import sys, yaml
with open(sys.argv[1], "r", encoding="utf-8") as f:
    cfg = (yaml.safe_load(f) or {}).get("system", {})
tls_port = int(cfg["tls_port"])
https_port = int(cfg["https_port"])
early_n = int(cfg["early_n"])
print(f"export TLS_PORT={tls_port}")
print(f"export HTTPS_PORT={https_port}")
print(f"export EARLY_N={early_n}")
PYEOF
)"
