#Requires -Version 5.1
<#
.SYNOPSIS
    Validates host prerequisites, generates CSPRNG secrets (.env), issues internal
    OpenSSL X.509 SSL/TLS certificates (Root CA + node certs), and starts the
    TUM-OpenSIEM Single-Node Sandbox (Mandatory End-to-End TLS).
.EXAMPLE
    .\setup-sandbox.ps1
    .\setup-sandbox.ps1 -Up
    .\setup-sandbox.ps1 -ForceCerts -Up
    .\setup-sandbox.ps1 -WithLocalAi -WithLogStore -WithCyberRange -Up
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$ForceCerts,
    [switch]$SkipCertGen,
    [switch]$WithLocalAi,
    [switch]$WithLogStore,
    [switch]$WithCyberRange,
    [switch]$Up
)

$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$envPath = Join-Path $scriptDir '.env'
$certDir = Join-Path $scriptDir 'config\tum_ssl_certs'

function Test-Prerequisites {
    Write-Host "[PREFLIGHT] Checking TUM-OpenSIEM Docker host prerequisites..." -ForegroundColor Cyan

    # 1. Docker CLI & Engine >= 20.10
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "Docker CLI not found in PATH. Install Docker Desktop / Docker Engine >= 20.10.0 first."
    }
    $dockerServerVer = (& docker version --format '{{.Server.Version}}' 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($dockerServerVer)) {
        throw "Docker daemon is not reachable. Start Docker Desktop / Docker Engine first."
    }
    Write-Host "  [OK] Docker Engine: $dockerServerVer" -ForegroundColor Green

    $composeVer = (& docker compose version --short 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw "Docker Compose v2+ plugin is required."
    }
    Write-Host "  [OK] Docker Compose: $composeVer" -ForegroundColor Green

    # 2. CPU Cores (>= 2 minimum, >= 4 recommended)
    $cores = [Environment]::ProcessorCount
    if ($cores -lt 2) {
        throw "Insufficient CPU cores ($cores). Minimum required: 2 cores (4+ recommended)."
    }
    Write-Host "  [OK] Logical CPU cores: $cores" -ForegroundColor Green

    # 3. Host RAM (>= 4 GiB minimum, >= 8 GiB recommended)
    try {
        $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $totalRamGb = [Math]::Round($osInfo.TotalVisibleMemorySize / 1MB, 1)
        if ($totalRamGb -lt 3.8) {
            throw "Insufficient RAM (${totalRamGb} GiB). Minimum required: 4 GiB (8 GiB+ recommended)."
        }
        Write-Host "  [OK] Host RAM: ${totalRamGb} GiB" -ForegroundColor Green
    }
    catch {
        Write-Host "  [WARN] Unable to query host RAM via CIM: $($_.Exception.Message)" -ForegroundColor Yellow
    }

    # 4. Free Disk Space (>= 5 GB sandbox minimum, >= 50 GB production recommended)
    try {
        $driveName = (Get-Item $scriptDir).PSDrive.Name
        $drive = Get-PSDrive -Name $driveName -ErrorAction Stop
        $freeGb = [Math]::Round($drive.Free / 1GB, 1)
        if ($freeGb -lt 5) {
            throw "Insufficient free disk space on ${driveName}: (${freeGb} GB). Minimum 5 GB required for sandbox (50 GB+ for production)."
        }
        elseif ($freeGb -lt 50) {
            Write-Host "  [WARN] Free disk space on ${driveName}: is ${freeGb} GB (50 GB+ recommended for production WORM storage)." -ForegroundColor Yellow
        }
        else {
            Write-Host "  [OK] Free disk space on ${driveName}: ${freeGb} GB" -ForegroundColor Green
        }
    }
    catch {
        Write-Host "  [WARN] Unable to inspect disk space: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

function New-RandomSecret {
    param([int]$ByteCount = 24)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return ([Convert]::ToBase64String($bytes) -replace '[+/=]', '').Substring(0, [Math]::Min(32, $ByteCount))
}

function New-HexKey {
    param([int]$ByteCount = 32)
    $bytes = New-Object byte[] $ByteCount
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
    }
    finally {
        $rng.Dispose()
    }
    return ([BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

Test-Prerequisites

if ((Test-Path $envPath) -and (-not $Force)) {
    Write-Host "[INFO] .env already exists at $envPath (use -Force to regenerate)." -ForegroundColor Yellow
}
else {
    $pgPass = New-RandomSecret -ByteCount 24
    $redisPass = New-RandomSecret -ByteCount 24
    $chPass = New-RandomSecret -ByteCount 24
    $authSecret = New-HexKey -ByteCount 32
    $adminPass = "Admin-" + (New-RandomSecret -ByteCount 12) + "!"
    $analystPass = "Analyst-" + (New-RandomSecret -ByteCount 12) + "!"
    $auditorPass = "Auditor-" + (New-RandomSecret -ByteCount 12) + "!"

    $aiEnabled = if ($WithLocalAi) { 'true' } else { 'false' }
    $chEndpoint = if ($WithLogStore) { 'http://tum-log-clickhouse:8123' } else { '' }
    $chInsecure = if ($WithLogStore) { 'true' } else { 'false' }

    $envContent = @"
# Generated by setup-sandbox.ps1 at $(Get-Date -Format 'o')
SIEM_HTTPS_PORT=5200
SIEM_SYSLOG_PORT=5514
SIEM_CORS_ORIGIN=https://localhost:5200
ASPNETCORE_ENVIRONMENT=Production
TZ=Asia/Bangkok

# X.509 SSL/TLS PKI Certificate Settings
CA_DAYS=3650
CERT_DAYS=825
SIEM_EXTRA_SANS=

# Application Control-Plane DB (PostgreSQL 16 TLS — NOT Log Storage)
POSTGRES_PORT=5432
POSTGRES_DB=tum_siem_app
POSTGRES_USER=tum_app
POSTGRES_PASSWORD=$pgPass

# Application Cache (Redis 7 TLS-only)
REDIS_PORT=6379
REDIS_PASSWORD=$redisPass

# Auth & Bootstrap Accounts
TUM_AUTH_SECRET=$authSecret
TUM_ADMIN_PASSWORD=$adminPass
TUM_ANALYST_PASSWORD=$analystPass
TUM_AUDITOR_PASSWORD=$auditorPass

# SIEM Statutory Settings
WORM_RETENTION_DAYS=90
ALERT_RISK_THRESHOLD=70.0
NTP_SERVER_HOST=time.navy.mi.th

# BYOM AI Provider
TUM_AI_ENABLED=$aiEnabled
TUM_AI_PROVIDER=ollama
TUM_AI_BASE_URL=http://tum-local-ai:11434
TUM_AI_MODEL=llama3.1:8b
TUM_AI_API_KEY=
OLLAMA_PORT=11434

# Optional Dedicated Log Store (--profile log-store)
CLICKHOUSE_ENDPOINT=$chEndpoint
CLICKHOUSE_HTTP_PORT=8123
CLICKHOUSE_NATIVE_PORT=9000
CLICKHOUSE_DATABASE=tum_siem_logs
CLICKHOUSE_USER=tum_log_writer
CLICKHOUSE_PASSWORD=$chPass
CLICKHOUSE_ALLOW_INSECURE_TRANSPORT=$chInsecure
"@

    [System.IO.File]::WriteAllText($envPath, $envContent, [System.Text.UTF8Encoding]::new($false))
    Write-Host "[OK] Created $envPath with cryptographically generated secrets." -ForegroundColor Green
    Write-Host ""
    Write-Host "Bootstrap Console Credentials (saved in .env):" -ForegroundColor Cyan
    Write-Host "  admin   : $adminPass"
    Write-Host "  analyst : $analystPass"
    Write-Host "  auditor : $auditorPass"
    Write-Host ""
}

# Mandatory SSL/TLS PKI Certificate Generation (Wazuh-Docker standard)
if (-not $SkipCertGen) {
    Write-Host "[PKI] Issuing / verifying X.509 SSL/TLS certificates (Root CA + SIEM + PostgreSQL + Redis + Agent)..." -ForegroundColor Cyan
    Push-Location $scriptDir
    try {
        $prevForceRegen = $env:FORCE_REGENERATE
        if ($ForceCerts) { $env:FORCE_REGENERATE = 'true' }
        try {
            & docker compose -f generate-certs.yml run --rm cert-generator
            if ($LASTEXITCODE -ne 0) {
                throw "Certificate generation failed (exit code $LASTEXITCODE)."
            }
        }
        finally {
            $env:FORCE_REGENERATE = $prevForceRegen
        }
    }
    finally {
        Pop-Location
    }
}

$requiredCerts = @(
    'root-ca.pem',
    'tum-siem-server.pem',
    'tum-siem-server-key.pem',
    'tum-app-db.pem',
    'tum-app-db-key.pem',
    'tum-app-cache.pem',
    'tum-app-cache-key.pem'
)
foreach ($c in $requiredCerts) {
    $full = Join-Path $certDir $c
    if (-not (Test-Path $full)) {
        throw "Mandatory TLS certificate missing: $full. Run: docker compose -f generate-certs.yml run --rm cert-generator"
    }
}
Write-Host "[OK] All mandatory X.509 SSL/TLS certificates verified in $certDir" -ForegroundColor Green

$profileArgs = @()
if ($WithLocalAi) { $profileArgs += @('--profile', 'local-ai') }
if ($WithLogStore) { $profileArgs += @('--profile', 'log-store') }
if ($WithCyberRange) { $profileArgs += @('--profile', 'cyber-range') }

$profileCmd = if ($profileArgs.Count -gt 0) { ($profileArgs -join ' ') + ' ' } else { '' }
Write-Host ""
Write-Host "Next command:" -ForegroundColor Cyan
Write-Host "  docker compose ${profileCmd}up -d --build"
Write-Host "HTTPS Console URL:" -ForegroundColor Cyan
Write-Host "  https://localhost:5200  (Root CA: $certDir\root-ca.pem)"

if ($Up) {
    Push-Location $scriptDir
    try {
        $allArgs = @('compose') + $profileArgs + @('up', '-d', '--build')
        & docker @allArgs
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    finally {
        Pop-Location
    }
}
