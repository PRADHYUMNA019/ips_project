$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    python -m ruff check .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python -m ruff format --check .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python -m mypy ips datasets audit demo --ignore-missing-imports --explicit-package-bases
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python audit/check_netns_refs.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python audit/check_canonical_key.py
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python audit/check_claims.py
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
