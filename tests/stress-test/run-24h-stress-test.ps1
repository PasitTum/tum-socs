<#
.SYNOPSIS
    TUM-OpenSIEM HTTP/Syslog Load & Stress Test Runner.
.DESCRIPTION
    Verifies a live TUM-OpenSIEM server endpoint is reachable (failing closed if absent)
    and executes tests/stress-test/stress-test-50k-eps.mjs.
.PARAMETER TargetEps
    Target events per second (default: 1,000 EPS)
.PARAMETER DurationHours
    Duration of test in hours (default: 24)
.PARAMETER DurationSeconds
    Override duration in seconds (useful for smoke tests, e.g. 60)
.PARAMETER TargetHost
    Target hostname (default: 127.0.0.1)
.PARAMETER TargetPort
    Target HTTP port (default: 5200; falls back to 5000 only if explicitly probing)
#>

param(
    [ValidateRange(10, 200000)]
    [int]$TargetEps = 1000,

    [double]$DurationHours = 24.0,

    [int]$DurationSeconds = 0,

    [string]$TargetHost = '127.0.0.1',

    [int]$TargetPort = 0
)

$ErrorActionPreference = 'Stop'

if ($DurationSeconds -eq 0) {
    $DurationSeconds = [int]($DurationHours * 3600)
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$reportPath = Join-Path $repoRoot "stress-test-report.json"
$harnessScript = Join-Path $scriptDir "stress-test-50k-eps.mjs"

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " TUM-OpenSIEM Load & Stress Test Runner" -ForegroundColor Cyan
Write-Host " Target Load      : $TargetEps EPS" -ForegroundColor Yellow
Write-Host " Test Duration    : $DurationSeconds seconds ($([Math]::Round($DurationSeconds / 3600, 2)) hours)" -ForegroundColor Yellow
Write-Host "=================================================================" -ForegroundColor Cyan

$env:TARGET_HOST = $TargetHost
$env:TARGET_EPS = $TargetEps.ToString()
$env:DURATION_SECONDS = $DurationSeconds.ToString()
$env:REPORT_FILE = $reportPath

Write-Host "`n[1/3] Checking TUM-OpenSIEM Server Endpoint availability..." -ForegroundColor Yellow
$portsToCheck = if ($TargetPort -gt 0) { @($TargetPort) } else { @(5200, 5000) }
$detectedPort = 0

foreach ($port in $portsToCheck) {
    try {
        $res = Invoke-WebRequest -Uri "http://${TargetHost}:${port}/health" -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        if ($res.StatusCode -eq 200) {
            $detectedPort = $port
            break
        }
    } catch {
        # Continue probing next candidate port
    }
}

if ($detectedPort -eq 0) {
    Write-Error "No running TUM-OpenSIEM HTTP server responded on ${TargetHost} ports $($portsToCheck -join ', '). Failing closed."
    exit 1
}

$env:TARGET_PORT = $detectedPort.ToString()
Write-Host "  -> TUM-OpenSIEM Server detected online at http://${TargetHost}:${detectedPort}" -ForegroundColor Green

Write-Host "`n[2/3] Initiating Stress Load Generator ($TargetEps EPS)..." -ForegroundColor Yellow
& node $harnessScript
if ($LASTEXITCODE -ne 0) {
    Write-Error "Stress harness exited with code $LASTEXITCODE."
    exit $LASTEXITCODE
}

Write-Host "`n[3/3] Inspecting Load Test Results..." -ForegroundColor Yellow
if (Test-Path $reportPath) {
    $report = Get-Content $reportPath -Raw | ConvertFrom-Json
    Write-Host "`n=================================================================" -ForegroundColor Cyan
    Write-Host " VERDICT             : $($report.memoryLeakAnalysis.verdict)" -ForegroundColor Cyan
    Write-Host " Acknowledged EPS    : $($report.observedAcknowledgedEps.ToString('N0')) EPS" -ForegroundColor White
    Write-Host " Sent / Ack / Err    : $($report.totalEventsSent) / $($report.totalAcknowledged) / $($report.totalErrors)" -ForegroundColor White
    Write-Host " Full JSON Report    : $reportPath" -ForegroundColor Gray
    Write-Host "=================================================================" -ForegroundColor Cyan
}
