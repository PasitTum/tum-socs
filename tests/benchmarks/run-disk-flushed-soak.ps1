<#
.SYNOPSIS
    EI-VS v2.0.0 Section 5 Reproducible Disk-Flushed WORM Soak Benchmark Runner.
.DESCRIPTION
    Executes the real persistent disk-flushed TamperProofLogChain / TumLogEngine soak benchmark
    (FileOptions.WriteThrough + FileStream.Flush(flushToDisk: true)), writes the JSON artifact to
    artifacts/benchmarks/, computes its SHA-256 digest, and prints an EI-VS compliant metrics table.
.PARAMETER WarmUpMs
    Warm-up duration in milliseconds (default: 1000).
.PARAMETER SampleCount
    Number of measured sampling windows (minimum 10 per EI-VS Section 5; default: 10).
.PARAMETER SampleWindowMs
    Duration of each sampling window in milliseconds (default: 200).
.PARAMETER Configuration
    Build configuration passed to dotnet test (default: Release).
.PARAMETER OutputDir
    Target directory for JSON benchmark artifact and SHA-256 digest (default: artifacts/benchmarks).
#>

[CmdletBinding()]
param(
    [ValidateRange(50, 300000)]
    [int]$WarmUpMs = 1000,

    [ValidateRange(10, 1000)]
    [int]$SampleCount = 10,

    [ValidateRange(50, 60000)]
    [int]$SampleWindowMs = 200,

    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',

    [string]$OutputDir = ''
)

$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$testProject = Join-Path $repoRoot 'tests\Tum.Log.Tests\Tum.Log.Tests.csproj'

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot 'artifacts\benchmarks'
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$timestampTag = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ')
$artifactPath = Join-Path $OutputDir "disk-flushed-worm-soak-$timestampTag.json"
$digestFilePath = "$artifactPath.sha256"

$prevOut = $env:TUM_SOAK_REPORT_OUT
$prevWarmUp = $env:TUM_SOAK_WARMUP_MS
$prevSamples = $env:TUM_SOAK_SAMPLES
$prevWindow = $env:TUM_SOAK_WINDOW_MS

try {
    $env:TUM_SOAK_REPORT_OUT = $artifactPath
    $env:TUM_SOAK_WARMUP_MS = $WarmUpMs.ToString()
    $env:TUM_SOAK_SAMPLES = $SampleCount.ToString()
    $env:TUM_SOAK_WINDOW_MS = $SampleWindowMs.ToString()

    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host " TUM-OpenSIEM EI-VS v2.0.0 Disk-Flushed WORM Soak Benchmark Runner" -ForegroundColor Cyan
    Write-Host " Flush Mode   : Persistent Disk Write-Flush ENABLED (WriteThrough+fsync)" -ForegroundColor Yellow
    Write-Host " Parameters   : WarmUp=${WarmUpMs}ms | Samples=${SampleCount} x ${SampleWindowMs}ms | Config=${Configuration}" -ForegroundColor Yellow
    Write-Host " Artifact Out : $artifactPath" -ForegroundColor Gray
    Write-Host "========================================================================" -ForegroundColor Cyan

    & dotnet test $testProject `
        --configuration $Configuration `
        --filter 'FullyQualifiedName~DiskFlushedSoakBenchmark_SmokeRun_ProducesValidEivsMetrics' `
        --logger 'console;verbosity=normal'

    if ($LASTEXITCODE -ne 0) {
        throw "Disk-flushed soak benchmark execution failed with exit code $LASTEXITCODE."
    }

    if (-not (Test-Path -LiteralPath $artifactPath)) {
        throw "Expected benchmark artifact was not created at '$artifactPath'."
    }

    $fileHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath $digestFilePath -Value "$fileHash  $(Split-Path -Leaf $artifactPath)" -Encoding Ascii

    $report = Get-Content -LiteralPath $artifactPath -Raw | ConvertFrom-Json

    Write-Host ""
    Write-Host "=== EI-VS v2.0.0 SECTION 5 BENCHMARK SUMMARY (DISK-FLUSHED WORM) ===" -ForegroundColor Green
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Metric', 'Observed Value')
    Write-Host ("|{0}|{1}|" -f ('-' * 32), ('-' * 48))
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Persistent Disk Flush', "$($report.hardware.persistentDiskFlushEnabled) (WriteThrough + Flush(true))")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'CPU Model', $report.hardware.cpuModel)
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Logical Cores / RAM', "$($report.hardware.logicalCoreCount) cores / $($report.hardware.totalPhysicalRamGiB) GiB")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'OS / Runtime', "$($report.hardware.osDescription) | $($report.hardware.dotNetRuntime)")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Filesystem / Drive', "$($report.hardware.filesystemType) ($($report.hardware.driveType))")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Warm-Up / Samples', "$($report.warmUpDurationMs) ms / N=$($report.sampleCount) x $($report.sampleWindowMs) ms")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Total Measured Events', "$($report.totalMeasuredEvents) ($($report.totalLedgerBytesOnDisk) bytes on disk)")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Sustained Disk-Flushed EPS', "$($report.sustainedEpsMean) EPS (95% CI: [$($report.ci95LowerEps), $($report.ci95UpperEps)])")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Sample Variance / StdDev', "s^2=$($report.sampleVariance) | s=$($report.sampleStdDev)")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Latency p50 / p90 / p99 (ms)', "$($report.latencyP50Ms) / $($report.latencyP90Ms) / $($report.latencyP99Ms) ms")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'WORM Merkle Chain Verified', "$($report.chainIntegrityVerified)")
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Report Canonical SHA-256', $report.reportSha256Digest)
    Write-Host ("| {0,-30} | {1,-46} |" -f 'Artifact File SHA-256', $fileHash)
    Write-Host "========================================================================" -ForegroundColor Cyan
}
finally {
    $env:TUM_SOAK_REPORT_OUT = $prevOut
    $env:TUM_SOAK_WARMUP_MS = $prevWarmUp
    $env:TUM_SOAK_SAMPLES = $prevSamples
    $env:TUM_SOAK_WINDOW_MS = $prevWindow
}
