$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
& (Join-Path $RepoRoot "demo\run_demo.ps1") @args
exit $LASTEXITCODE
