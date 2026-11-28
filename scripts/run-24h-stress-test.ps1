<#
.SYNOPSIS
    Thin wrapper delegating to canonical runner at tests/stress-test/run-24h-stress-test.ps1.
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
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$canonicalScript = Join-Path $repoRoot "tests\stress-test\run-24h-stress-test.ps1"

& $canonicalScript @PSBoundParameters
exit $LASTEXITCODE
