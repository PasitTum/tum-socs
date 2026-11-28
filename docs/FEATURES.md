# TUM-OpenSIEM Verified Feature Matrix

- **Baseline Branch:** `develop` (`4d6ab87` + `RFC-DOCS-001`)
- **Governance Standard:** [RFC-DOCS-001](RFC-DOCS-001.md) · [EI-VS v2.0.0](../GEMINI.md)

Every capability below uses the five mutually exclusive statuses defined in `RFC-DOCS-001`: `IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, `DEPRECATED`.

---

## 1. Platform & Architecture Foundations

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **4-Layer Clean Architecture** | `IMPLEMENTED` | `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, `tests/Tum.Log.Tests/CleanArchitectureTests.cs` | Automated reflection & folder-boundary tests enforce strict `Server -> Infrastructure -> Application -> Domain` layering. |
| **Standalone Logging SDK (`Tum.Log`)** | `IMPLEMENTED` | `Tum.Log/` (`IsAotCompatible=true`) | Independently consumable engine for PII redaction, threat detection, and SHA-256 WORM JSONL chaining. |
| **Endpoint Agent (`Tum.Siem.Agent`)** | `IMPLEMENTED` | `Tum.Siem.Agent/` | Heartbeats with SHA-256 token auth, OS inventory, SHA-256 File Integrity Monitoring (FIM), rotation-safe log tailing. |
| **Web Console (`Tum.Siem.Web`)** | `IMPLEMENTED` | `Tum.Siem.Web/` (React 19, Vite 8, Tailwind v4) + Electron shell | Bilingual Thai/English UI, tabular telemetry HUD, RBAC permission-gated views. |
| **Native AOT (`PublishAot`) Publishing** | `PARTIAL` | `Tum.Log/Infrastructure/Serialization/TumLogJsonSerializerContext.cs` | Source-generated JSON & `<IsAotCompatible>true</IsAotCompatible>` on SDK/Agent; `PublishAot=true` is not enabled on `Tum.Siem.Server`. |

---

## 2. Ingestion, Parsing & Storage

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **HTTP Log & Batch Ingestion** | `IMPLEMENTED` | `LogsController`, `DecodersController`, `AgentIngestController`, `EventIngestionPipeline` | Enforces `[Authorize(Policy = ...)]` or constant-time `X-Agent-Token` authentication. |
| **Syslog Receiver (UDP/TCP)** | `IMPLEMENTED` | `SyslogListenerService`, `SyslogFrameReader`, `SyslogListenerOptions` | Bounded channel, RFC 5426 UDP & RFC 6587 TCP octet-counting/newline framing, 5s bounded shutdown drain. |
| **Log Decoder Pipeline** | `IMPLEMENTED` | `LogDecoderPipeline` + 5 decoders (`Tum.Log/Infrastructure/Decoders/`) | Windows Event XML, Nginx/Apache Access, OpenSSH/Sudo, Firewall (UFW/iptables/pf), Syslog RFC 5424/3164; 32 KB ReDoS cap. |
| **PII Redaction & Outbound Leak Shield** | `IMPLEMENTED` | `TumPiiSanitizer`, `OutboundLeakDetector` | Thai Citizen ID (Modulo-11), Credit Card (Luhn), Passport, Thai Phone, Email, JWT Bearer, JSON secret keys. |
| **Smart Sampling Governor** | `IMPLEMENTED` | `SmartSamplingGovernor` | Surge throttling of repetitive benign traffic **after** 100% WORM ledger persistence. |
| **WORM SHA-256 Merkle Ledger & PII Scrubber** | `IMPLEMENTED` | `TamperProofLogChain`, `LedgerPiiScrubber`, `LedgerCommand` | Versioned entry hashing (`v1`/`v2`), binary Merkle tree, streaming disk verification/export, `ledger scrub-raw-pii` CLI. External legal certification is `PLANNED`. |
| **ClickHouse Write Replicator & Query Pushdown** | `PARTIAL` | `ClickHouseSinkAdapter`, `ColumnarLedgerReplicator`, `LedgerFileReader`, `ClickHouseQueryTranslator`, `ClickHouseStorageOptions` | `ReplacingMergeTree` + `FINAL` queries, multi-format `ParseStoredTimestamp`, purge-safe header fingerprints, CWE-319 TLS validation implemented & unit-tested; multi-hour live ClickHouse disk soak uncertified. |
| **DuckDB Embedded Storage Adapter** | `PARTIAL` | `DuckDbSinkAdapter` (`DuckDB.NET.Data.Full` `1.5.6.1`) | Implemented & unit-tested in `Tum.Log`; opt-in only, not wired as default `Tum.Siem.Server` query backend, soak uncertified. |

---

## 3. Threat Detection, Hunting, Incidents & Compliance

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **Sigma Rule Engine (20 Baseline Rules)** | `IMPLEMENTED` | `SigmaRuleEngine`, `SigmaRuleParser`, `SigmaRuleLoaderService`, `rules/**/*.yml` | Custom YAML rule CRUD + persistence + ephemeral sandbox tester (`POST /api/sigma/rules/test`). |
| **Dynamic Risk Scoring (0–100)** | `IMPLEMENTED` | `DynamicRiskEngine`, `ThreatAnalyticsEngine` | Contextual severity scoring from Sigma hits, threat vectors, and asset risk weights. |
| **Wave A: SCA Posture, OSV CVE & Passive FIM** | `IMPLEMENTED` | `PostureAndCveService`, `EndpointDepthService`, `PostureController`, `FimController` | Fail-closed OSV.dev batch CVE lookup + runtime posture baseline evaluation. |
| **Wave B: Threat Hunting & 14-Tactic MITRE Matrix** | `IMPLEMENTED` | `ThreatHuntingService`, `ThreatHuntingController` | Queries authentic WORM ledger, Sigma engine, and agent fleet; 14 Enterprise tactics (`TA0043`–`TA0040`). |
| **Wave C: Compliance Evaluator & Cloud Connectors** | `IMPLEMENTED` | `ComplianceFrameworksService`, `CloudConnectorsService`, `ComplianceFrameworksController`, `CloudConnectorsController` | Evaluates 5 frameworks honestly from live config/WORM/FIM state; SSRF-guarded external cloud/Docker audit pullers (fail closed if unconfigured). |
| **Incident Case Management** | `IMPLEMENTED` | `IncidentManagementService`, `IncidentsController` | `open`, `investigating`, `contained`, `resolved`, `false_positive` lifecycle with analyst assignment & triage notes. |
| **Kernel eBPF Packet & File Tracing** | `IN_PROGRESS` | `EbpfPacketSniffer`, `EbpfFileHookMonitor`, `EbpfFileTracingService` | User-space simulated/prototype monitors only; no active Linux/Windows kernel eBPF probe attachment. |
| **Deployment Generator & AWS EC2 Driver** | `PARTIAL` | `DeploymentGeneratorService`, `InfraOrchestratorService` | Generates Docker/Helm configs (`IMPLEMENTED`); AWS EC2 API provisioning returns fail-closed `[OFFLINE_UNCONFIGURED_CREDENTIALS]` (`PARTIAL`/`PLANNED`). |
| **SOAR Playbook Engine** | `PLANNED` | — | No automated playbook execution engine exists yet. |

---

## 4. Security, Identity, AI & Control Plane

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **RBAC (35 Permissions & Permission Groups)** | `IMPLEMENTED` | `SiemPermissions`, `AuthService`, `UsersController`, `bearer` policy enforcement | 35 permission codes, group CRUD, member inheritance, fail-closed checks protecting self-delete and last Administrator. |
| **OAuth 2.0 PKCE / RS256 OIDC & External SSO** | `IMPLEMENTED` | `OidcProviderService`, `OidcFederationService`, `OAuth2OidcController`, `OidcFederationController` | RFC 7636 S256 PKCE, JWKS (`/.well-known/jwks.json`), external IdP federation (Google/Microsoft/GitHub/Generic OIDC). |
| **PostgreSQL Control Plane & Atomic JSON Fallback** | `IMPLEMENTED` | `PostgresControlPlaneStore` (`Npgsql 8.0.6`), JSON file stores | Users, tokens, groups, alerts, incidents, agents persist atomically to JSON or PostgreSQL (`ConnectionStrings:AppDatabase`). |
| **OWASP ASVS Web Audit Trail** | `IMPLEMENTED` | `WebAuditMiddleware`, `WebAuditService`, `AuditController` | Separate hash-chained JSONL trail + critical mutation/403 mirroring into WORM ledger. |
| **Tenant Isolation (`TenantId` Multi-Tenancy)** | `PLANNED` | *(0 C# matches in `Tum.Siem.*` / `Tum.Log/`)* | Currently single-tenant / single-instance with RBAC. Per-tenant data isolation is tracked in [RBAC.md](security/RBAC.md). |
| **BYOM AI Threat Analyzer (Local + Cloud)** | `PARTIAL` | `AiThreatAnalyzerService`, `AiProviders`, `AiController` | Supports Ollama (local), OpenAI-compatible, Gemini, Anthropic with SSRF metadata blocking, PII re-sanitization, and prompt delimiter escaping; automated feedback/training loop is `PLANNED`. |
| **Live Stratum 1 NTP Time Sync** | `PLANNED` | `StatusController.cs:72-73` | Returns `NtpSynchronizedWith = null` rather than echoing static configuration. |
