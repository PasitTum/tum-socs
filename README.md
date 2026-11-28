> [!WARNING]
> ### CTA-RI Audit Notice: Performance & Compliance Claim Calibration
> **Issued By:** Office of the Chief Technical Auditor & Resident Technical Auditor for Log Mesh (RTA-03)  
> **Classification:** **Tier 1 Engineering Prototype / Active Core Development**  
> **Governance Standard:** [EI-VS v2.0.0 (`TUM-STD-ENG-001`)](GEMINI.md) · [Documentation Standard (`RFC-DOCS-001`)](docs/RFC-DOCS-001.md)
>
> 1. **Benchmark Calibration:** Any cited "8.8M EPS" / "737k EPS/core" figure originates from an in-memory `Channel`-based RingBuffer micro-benchmark (~11ms RAM burst, **no disk flush**). Verified sustained disk-flushed multi-hour soak telemetry is tracked separately under [Testing & Benchmarks](docs/development/TESTING.md).
> 2. **Statutory Compliance Boundary:** The SHA-256 + Merkle chained WORM `.jsonl` ledger implements cryptographic tamper-evidence aligned with Thai Computer Crime Act B.E. 2560 Section 26 design semantics, **without** third-party statutory or ISO/IEC 27001 certification.
> 3. **Feature Honesty:** Simulated or incomplete modules (kernel eBPF probes, multi-tenant isolation, live NTP sync) are explicitly tagged `IN_PROGRESS` or `PLANNED` across all documentation.

# TUM-OpenSIEM (`TUM-SOCS`)

[![.NET 8.0](https://img.shields.io/badge/.NET-8.0_LTS-512BD4.svg)](https://dotnet.microsoft.com/)
[![React 19](https://img.shields.io/badge/React-19_%2B_Vite_8-087EA4.svg)](Tum.Siem.Web/package.json)
[![License](https://img.shields.io/badge/Current_License-Apache_2.0-blue.svg)](LICENSE)
[![Docs Governance](https://img.shields.io/badge/Docs-RFC--DOCS--001-0F766E.svg)](docs/RFC-DOCS-001.md)

**TUM-OpenSIEM** is a sovereign Security Information & Event Management (SIEM) platform engineered on **.NET 8 LTS** (4-layer Clean Architecture), **React 19 + TypeScript**, **ClickHouse**, **PostgreSQL**, and an immutable **SHA-256 WORM Merkle Ledger**, designed to eliminate per-GB "Ingestion Tax" while maintaining strict engineering integrity.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Ingest["1. Ingestion & Parsing"]
        HTTP["HTTP / Agent Ingest"]
        SYSLOG["Syslog UDP/TCP (5514)"]
        DEC["LogDecoderPipeline (5 Decoders)"]
    end

    subgraph Core["2. Tum.Log & Core Pipeline"]
        RB["RingBuffer Ingestor"]
        PII["TumPiiSanitizer & Leak Shield"]
        GOV["SmartSamplingGovernor"]
        SIG["SigmaRuleEngine (20 Rules) + Risk"]
    end

    subgraph Storage["3. Durability & Query"]
        WORM["TamperProofLogChain (WORM JSONL v2)"]
        REP["ColumnarLedgerReplicator"]
        CH["ClickHouse (ReplacingMergeTree + FINAL)"]
        PG["PostgreSQL / Atomic JSON Control Plane"]
    end

    subgraph App["4. Server & HUD"]
        API["Tum.Siem.Server (Clean Architecture)"]
        WEB["Tum.Siem.Web (React 19 Console)"]
    end

    HTTP --> DEC --> RB
    SYSLOG --> DEC
    RB --> PII --> WORM
    WORM --> GOV --> SIG --> API
    WORM --> REP --> CH --> API
    PG --> API
    API <--> WEB
```

---

## Implementation Snapshot (`develop` Baseline)

Status taxonomy per [`RFC-DOCS-001`](docs/RFC-DOCS-001.md): `IMPLEMENTED` · `PARTIAL` · `IN_PROGRESS` · `PLANNED` · `DEPRECATED`.

| Capability Area | Status | Verified Summary |
| :--- | :--- | :--- |
| **Clean Architecture Backend** | `IMPLEMENTED` | `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server` (29 API controllers + `CleanArchitectureTests`), plus `Tum.Log` & `Tum.Siem.Agent`. |
| **WORM Ledger & PII Scrubber** | `IMPLEMENTED` | Append-only SHA-256 hash chain (v1/v2), binary Merkle root, Thai ID Modulo-11 / Luhn PAN redaction, offline CLI (`ledger scrub-raw-pii`). External legal audit is `PLANNED`. |
| **Syslog & Log Decoders** | `IMPLEMENTED` | Bounded UDP/TCP RFC 5426 / 6587 listener (`SyslogListenerService`) + 5 built-in decoders (`SyslogRfc`, `Nginx`, `OpenSsh`, `Firewall`, `WindowsEventXml`). |
| **ClickHouse Write & Query Pushdown** | `PARTIAL` | `ColumnarLedgerReplicator` + parameterized `ILogQueryStore` (`ReplacingMergeTree` + `FINAL`) implemented & CI-tested; multi-hour live disk soak uncertified. |
| **Detection, Hunting & Incident Ops** | `IMPLEMENTED` | 20 baseline Sigma YAML rules, Dynamic Risk (0–100), Threat Hunting (14 MITRE tactics), Incident Case Management, OWASP ASVS `WebAuditService`. |
| **Auth, OIDC & RBAC** | `IMPLEMENTED` | PBKDF2-SHA256 auth, OAuth 2.0 PKCE + RS256 OIDC + IdP Federation, 35 granular RBAC permissions & groups. **Multi-Tenant Isolation is `PLANNED`.** |
| **DuckDB & Native AOT Publishing** | `PARTIAL` | `DuckDbSinkAdapter` (`DuckDB.NET.Data.Full` `1.5.6.1`) and `<IsAotCompatible>` on SDK/Agent exist; not default server storage / `PublishAot` inactive on Server. |
| **AI Threat Analyzer (BYOM)** | `PARTIAL` | `AiThreatAnalyzerService` supports Ollama (local), OpenAI-compatible, Gemini, and Anthropic with SSRF & delimiter guards; automated training loop is `PLANNED`. |
| **Kernel eBPF Probes** | `IN_PROGRESS` | `EbpfPacketSniffer` / `EbpfFileHookMonitor` are user-space simulated prototypes; live kernel eBPF hooks are not active. |

Full details: [Feature Matrix](docs/FEATURES.md)

---

## Quick Start

### Option 1: Docker Compose Appliance

```bash
git clone https://github.com/TUMOhm/tum-socs.git
cd tum-socs
export CLICKHOUSE_PASSWORD="your-strong-clickhouse-password"
docker compose up -d
```

- **Web Console & API:** `http://localhost:5200`
- **Syslog Receiver:** Host port `514` (UDP/TCP) mapped to container non-root port `5514`
- **Offline Maintenance CLI (Stop Server First & Keep Persistent Backup):**
  ```bash
  # Stop the server/container first (`&&` skips scrubbing if stopping fails) and mount a persistent host backup directory
  mkdir -p ./tum_logs_backup && chmod 700 ./tum_logs_backup && \
    docker compose stop tum-siem-appliance && \
    docker compose run --rm -v "$(pwd)/tum_logs_backup:/backup" --entrypoint dotnet tum-siem-appliance \
      Tum.Siem.Server.dll ledger scrub-raw-pii --storage /app/tum_logs --backup /backup && \
    docker compose start tum-siem-appliance
  ```

### Option 2: Local Build & Verification

```bash
dotnet build Tum.Socs.sln
dotnet test Tum.Socs.sln --configuration Release
```

For full Windows/Linux setup and Frontend (`Tum.Siem.Web`) commands, see [`DEVELOPMENT_SETUP.md`](docs/development/DEVELOPMENT_SETUP.md), [`TESTING.md`](docs/development/TESTING.md), and [`README-PLATFORMS.md`](README-PLATFORMS.md).

---

## Documentation Navigation (`RFC-DOCS-001`)

| Category | Scope | Key Documents |
| :--- | :--- | :--- |
| **01 — Overview** | Vision, roadmap, calibrated feature status | [`PROJECT_VISION.md`](docs/PROJECT_VISION.md) · [`ROADMAP.md`](docs/ROADMAP.md) · [`FEATURES.md`](docs/FEATURES.md) · [`RFC-DOCS-001.md`](docs/RFC-DOCS-001.md) |
| **02 — Architecture** | Clean Architecture layers, data flow, stack, ADRs | [`docs/architecture/`](docs/architecture/README.md) · [`SYSTEM_ARCHITECTURE.md`](docs/architecture/SYSTEM_ARCHITECTURE.md) · [`DATA_FLOW.md`](docs/architecture/DATA_FLOW.md) · [`TECH_STACK.md`](docs/architecture/TECH_STACK.md) |
| **03 — Engineering** | Git Flow, setup, coding standards, testing | [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`GIT_FLOW.md`](GIT_FLOW.md) · [`DEVELOPMENT_SETUP.md`](docs/development/DEVELOPMENT_SETUP.md) · [`CODING_STANDARDS.md`](docs/development/CODING_STANDARDS.md) · [`TESTING.md`](docs/development/TESTING.md) |
| **04 — Security** | AuthN/OIDC, RBAC, tenant roadmap, WORM audit | [`SECURITY.md`](SECURITY.md) · [`SECURITY_ARCHITECTURE.md`](docs/security/SECURITY_ARCHITECTURE.md) · [`RBAC.md`](docs/security/RBAC.md) · [`THREAT_MODEL.md`](docs/security/THREAT_MODEL.md) · [`AUDIT_LOGGING.md`](docs/security/AUDIT_LOGGING.md) |
| **05 — SIEM Features** | Ingestion, parsing, Sigma, detection, incidents, retention | [`LOG_INGESTION.md`](docs/features/LOG_INGESTION.md) · [`DETECTION_ENGINE.md`](docs/features/DETECTION_ENGINE.md) · [`INCIDENT_MANAGEMENT.md`](docs/features/INCIDENT_MANAGEMENT.md) · [`DATA_RETENTION.md`](docs/features/DATA_RETENTION.md) |
| **06 — AI Platform** | Agent rules, BYOM AI hosting, security, approval matrix | [`AGENTS.md`](AGENTS.md) · [`GEMINI.md`](GEMINI.md) · [`.github/copilot-instructions.md`](.github/copilot-instructions.md) · [`AI_ARCHITECTURE.md`](docs/ai/AI_ARCHITECTURE.md) · [`AI_DEVELOPMENT_WORKFLOW.md`](docs/ai/AI_DEVELOPMENT_WORKFLOW.md) · [`AI_APPROVAL_POLICY.md`](docs/ai/AI_APPROVAL_POLICY.md) |
