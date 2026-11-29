$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    python -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    python -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
