$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:OMP_NUM_THREADS = "4"
$env:MKL_NUM_THREADS = "4"
Push-Location $RepoRoot
try {
    python -m pytest -q @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
