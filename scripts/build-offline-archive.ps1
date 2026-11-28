# TUM-OpenSIEM Offline Container Archive Builder
$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$stagingDir = Join-Path $scriptDir ".appliance_staging"
$linuxDistDir = Join-Path $repoRoot "dist\linux-x64"

if (-not (Test-Path (Join-Path $linuxDistDir "Tum.Siem.Server"))) {
    Write-Error "Compiled Linux x64 server binary not found at '$linuxDistDir\Tum.Siem.Server'. Publish first with: dotnet publish Tum.Siem.Server/Tum.Siem.Server.csproj -c Release -r linux-x64 -o dist/linux-x64"
    exit 1
}

Write-Host "Creating staging directory: $stagingDir" -ForegroundColor Cyan
if (Test-Path $stagingDir) {
    Remove-Item -Recurse -Force $stagingDir
}
New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "clickhouse") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "rules") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "server") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $stagingDir "web") | Out-Null

# Copy Docker manifests from repository root
Copy-Item (Join-Path $repoRoot "Dockerfile") $stagingDir
Copy-Item (Join-Path $repoRoot "docker-compose.yml") $stagingDir

# Copy baseline Sigma detection rules
$rulesDir = Join-Path $repoRoot "rules"
Copy-Item -Recurse (Join-Path $rulesDir "*") (Join-Path $stagingDir "rules")
$sigmaRulesCount = (Get-ChildItem -File -Recurse $rulesDir).Count

# Copy compiled Linux x64 server runtime
Copy-Item (Join-Path $linuxDistDir "Tum.Siem.Server") (Join-Path $stagingDir "server")
Copy-Item (Join-Path $linuxDistDir "appsettings.json") (Join-Path $stagingDir "server")
if (Test-Path (Join-Path $linuxDistDir "wwwroot")) {
    Copy-Item -Recurse (Join-Path $linuxDistDir "wwwroot") (Join-Path $stagingDir "server")
}

# Copy standalone Web Console fallback
Copy-Item (Join-Path $repoRoot "visualizers\index.html") (Join-Path $stagingDir "web\hallmark-console.html")

# ClickHouse schema initialization script
$initSchemaSql = @"
CREATE DATABASE IF NOT EXISTS tum_siem;

CREATE TABLE IF NOT EXISTS tum_siem.security_events (
    log_id UUID,
    timestamp DateTime64(3, 'UTC'),
    event_name LowCardinality(String),
    category LowCardinality(String),
    severity LowCardinality(String),
    application_name LowCardinality(String),
    environment LowCardinality(String),
    user_id Nullable(String),
    client_ip String,
    request_path Nullable(String),
    http_method LowCardinality(Nullable(String)),
    status_code Nullable(Int32),
    execution_duration_ms Float64,
    payload_sanitized String,
    pii_redacted_count UInt32,
    tamper_proof_hash FixedString(64),
    previous_entry_hash FixedString(64),
    merkle_root FixedString(64),
    correlation_id String,
    standard_action LowCardinality(String),
    defense_mode LowCardinality(String),
    compliance_flags UInt32
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, category, severity, application_name);
"@
$initSchemaSql | Out-File -FilePath (Join-Path $stagingDir "clickhouse\init-schema.sql") -Encoding utf8

# ClickHouse sink config template (secret injected via CLICKHOUSE_PASSWORD env var at runtime)
$clickhouseConfig = @"
{
  "ClickHouseSink": {
    "IsEnabled": true,
    "EndpointUri": "http://clickhouse:8123",
    "Database": "tum_siem",
    "TableName": "security_events",
    "Username": "tum_admin",
    "Password": "${CLICKHOUSE_PASSWORD}",
    "AutoCreateSchema": true,
    "BatchSize": 10000,
    "FlushIntervalMs": 500,
    "MaxBufferCapacity": 500000
  }
}
"@
$clickhouseConfig | Out-File -FilePath (Join-Path $stagingDir "clickhouse\clickhouse-sink-config.json") -Encoding utf8

# Package manifest
$releaseTimestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$manifestJson = @"
{
  "name": "tum-opensiem-appliance-offline",
  "version": "2.0.0",
  "releaseDate": "$releaseTimestamp",
  "description": "TUM-OpenSIEM Enterprise Appliance Offline Bundle",
  "components": {
    "tum-siem-appliance": {
      "image": "tum-trust/tum-opensiem:2.0.0",
      "runtime": "dotnet-8.0-aspnet-alpine",
      "ports": ["5200:5200", "514:5514/udp", "514:5514/tcp"],
      "binary": "server/Tum.Siem.Server"
    },
    "clickhouse-sink": {
      "image": "clickhouse/clickhouse-server:24.3-alpine",
      "ports": ["8123:8123", "9000:9000"],
      "database": "tum_siem",
      "table": "security_events"
    }
  },
  "sigmaRulesCount": $sigmaRulesCount,
  "hallmarkConsoleWeb": "web/hallmark-console.html"
}
"@
$manifestJson | Out-File -FilePath (Join-Path $stagingDir "manifest.json") -Encoding utf8

$targetArchive = Join-Path $scriptDir "tum-opensiem-appliance-offline.tar.gz"
Write-Host "Compressing offline appliance archive with tar -> $targetArchive" -ForegroundColor Cyan

Set-Location $scriptDir
& tar -czvf $targetArchive -C $stagingDir .

if (Test-Path $targetArchive) {
    $archiveSizeMb = [math]::Round((Get-Item $targetArchive).Length / 1MB, 2)
    Write-Host "[SUCCESS] Created offline archive: $targetArchive ($archiveSizeMb MB)" -ForegroundColor Green
    Remove-Item -Recurse -Force $stagingDir
} else {
    Write-Host "[ERROR] Failed to generate $targetArchive" -ForegroundColor Red
    exit 1
}
