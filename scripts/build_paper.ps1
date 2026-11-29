$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    python paper/fill_numbers.py @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
