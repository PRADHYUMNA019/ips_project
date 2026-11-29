$ErrorActionPreference = "Continue"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$env:OMP_NUM_THREADS = "4"
$env:MKL_NUM_THREADS = "4"
if (-not $env:IPS_DATA_ROOT) { $env:IPS_DATA_ROOT = "D:\ips_data" }

Push-Location $RepoRoot
$Steps = @()
$OverallFail = $false
$StartAll = Get-Date

function Invoke-ReproStep {
    param([string]$Name, [scriptblock]$Block)
    $t0 = Get-Date
    Write-Host "`n=== [$Name] ===" -ForegroundColor Cyan
    & $Block
    $rc = $LASTEXITCODE
    $dt = [math]::Round(((Get-Date) - $t0).TotalSeconds, 2)
    $status = if ($rc -eq 0) { "PASS" } else { "FAIL" }
    if ($rc -ne 0) { $script:OverallFail = $true }
    $script:Steps += [PSCustomObject]@{
        Step     = $Name
        Status   = $status
        ExitCode = $rc
        Seconds  = $dt
    }
}

try {
    Invoke-ReproStep "1. Python bytecode compile check" { python -m compileall -q ips datasets audit demo tests }
    Invoke-ReproStep "2. Ruff lint & format check" { python -m ruff check . ; if ($LASTEXITCODE -eq 0) { python -m ruff format --check . } }
    Invoke-ReproStep "3. Mypy static type check" { python -m mypy ips datasets audit demo --ignore-missing-imports --explicit-package-bases }
    Invoke-ReproStep "4. Claims, title & C/Python schema sync" { python audit/check_claims.py }
    Invoke-ReproStep "5. Unit, property & fuzz test suite (V1)" { python -m pytest -q }
    Invoke-ReproStep "6. Deterministic synthetic smoke pipeline (2x)" { python demo/run_smoke_pipeline.py --check-determinism }

    if (Test-Path (Join-Path $env:IPS_DATA_ROOT "processed\tqh_c2_d_flows.parquet")) {
        Invoke-ReproStep "7. Real offline contract check (D:\ips_data)" { python -m pytest tests/test_real_pipeline_contract.py -q }
    } else {
        $Steps += [PSCustomObject]@{
            Step     = "7. Real offline contract check (D:\ips_data)"
            Status   = "SKIP (no D:\ips_data\processed yet)"
            ExitCode = 0
            Seconds  = 0.0
        }
    }

    $TotalSec = [math]::Round(((Get-Date) - $StartAll).TotalSeconds, 2)
    Write-Host "`n==================== REPRODUCE_ALL V1 SUMMARY (${TotalSec}s) ====================" -ForegroundColor Yellow
    $Steps | Format-Table -AutoSize | Out-String | Write-Host
    Write-Host "Scope: V1 Windows verification + synthetic smoke determinism. No Linux/kernel/real-testbed result exists yet."

    if ($OverallFail) {
        Write-Host "OVERALL: FAIL" -ForegroundColor Red
        exit 1
    }
    Write-Host "OVERALL: PASS" -ForegroundColor Green
    exit 0
} finally {
    Pop-Location
}
