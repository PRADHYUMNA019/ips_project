$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:OMP_NUM_THREADS = "4"
$env:MKL_NUM_THREADS = "4"
if (-not $env:IPS_DATA_ROOT) { $env:IPS_DATA_ROOT = "D:\ips_data" }
Push-Location $RepoRoot
try {
    python demo/run_real_offline_p10.py @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
