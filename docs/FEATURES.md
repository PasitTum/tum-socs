# TUM-OpenSIEM Verified Feature Matrix

- **Baseline Branch:** `develop` (`4d6ab87` + `RFC-DOCS-001`)
- **Governance Standard:** [RFC-DOCS-001](RFC-DOCS-001.md) · [EI-VS v2.0.0](../GEMINI.md)

Every capability below uses the five mutually exclusive statuses defined in `RFC-DOCS-001`: `IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, `DEPRECATED`.

---

## 1. Platform & Architecture Foundations

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **4-Layer Clean Architecture** | `IMPLEMENTED` | `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`; `tests/Tum.Log.Tests/CleanArchitectureTests.cs` (5 tests), `SiemServerArchitectureTests.cs` | Automated reflection & folder-boundary tests enforce strict `Server -> Infrastructure -> Application -> Domain` layering. |
| **Standalone Logging SDK (`Tum.Log`)** | `IMPLEMENTED` | `Tum.Log/Infrastructure/TumLogEngine.cs`; `tests/Tum.Log.Tests/TumLogEngineTests.cs`, `TumLogEnterpriseTests.cs` | Independently consumable engine for PII redaction, threat detection, and SHA-256 WORM JSONL chaining. |
| **Endpoint Agent (`Tum.Siem.Agent`)** | `IMPLEMENTED` | `Tum.Siem.Agent/Program.cs`; `tests/Tum.Log.Tests/EndpointAgentFimTests.cs`, `AgentInventoryCollectorTests.cs` | Heartbeats with SHA-256 token auth, OS inventory, SHA-256 File Integrity Monitoring (FIM), rotation-safe log tailing. |
| **Web Console (`Tum.Siem.Web`)** | `IMPLEMENTED` | `Tum.Siem.Web/src/`; CI `Lint, Typecheck & Build (Tum.Siem.Web)` (`oxlint`, `tsc -b --noEmit`, `vite build`) | Bilingual Thai/English UI, tabular telemetry HUD, RBAC permission-gated views. |
| **Native AOT (`PublishAot`) Publishing** | `PARTIAL` | `Tum.Log/Infrastructure/Serialization/TumLogJsonSerializerContext.cs` | Source-generated JSON & `<IsAotCompatible>true</IsAotCompatible>` on SDK/Agent; `PublishAot=true` is not enabled on `Tum.Siem.Server`. |

---

## 2. Ingestion, Parsing & Storage

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **HTTP Log & Batch Ingestion** | `IMPLEMENTED` | `LogsController.cs`, `DecodersController.cs`, `AgentIngestController.cs`, `EventIngestionPipeline.cs`; `TumOpenSiemEndToEndTests.cs` | Enforces `[Authorize(Policy = ...)]` or constant-time `X-Agent-Token` authentication. |
| **Syslog Receiver (UDP/TCP)** | `IMPLEMENTED` | `SyslogListenerService.cs`, `SyslogFrameReader.cs`, `SyslogListenerOptions.cs`; `tests/Tum.Log.Tests/SyslogListenerTests.cs` | Bounded channel, RFC 5426 UDP & RFC 6587 TCP octet-counting/newline framing, 5s bounded shutdown drain. |
| **Log Decoder Pipeline** | `IMPLEMENTED` | `Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs`; `tests/Tum.Log.Tests/LogDecoderPipelineTests.cs` | Windows Event XML, Nginx/Apache Access, OpenSSH/Sudo, Firewall (UFW/iptables/pf), Syslog RFC 5424/3164; 32 KB ReDoS cap. |
| **PII Redaction & Outbound Leak Shield** | `IMPLEMENTED` | `TumPiiSanitizer.cs`, `OutboundLeakDetector.cs`; `TumLogEnterpriseTests.cs` | Thai Citizen ID (Modulo-11), Credit Card (Luhn), Passport, Thai Phone, Email, JWT Bearer, JSON secret keys. |
| **Smart Sampling Governor** | `IMPLEMENTED` | `SmartSamplingGovernor.cs`; `tests/Tum.Log.Tests/SmartSamplingGovernorTests.cs` | Surge throttling of repetitive benign traffic **after** 100% WORM ledger persistence. |
| **WORM SHA-256 Merkle Ledger & PII Scrubber** | `IMPLEMENTED` | `TamperProofLogChain.cs`, `LedgerPiiScrubber.cs`, `LedgerCommand.cs`; `LedgerHashVersionTests.cs`, `LedgerPiiScrubberTests.cs`, `TamperProofLogChainBoundedWindowTests.cs` | Versioned entry hashing (`v1`/`v2`), binary Merkle tree, streaming disk verification/export, `ledger scrub-raw-pii` CLI. External legal certification is `PLANNED`. |
| **ClickHouse Write Replicator & Query Pushdown** | `PARTIAL` | `ClickHouseSinkAdapter.cs`, `ColumnarLedgerReplicator.cs`, `LedgerFileReader.cs`, `ClickHouseQueryTranslator.cs`; `ClickHouseStorageWiringTests.cs`, `ClickHouseQueryTests.cs` | `ReplacingMergeTree` + `FINAL` queries, multi-format `ParseStoredTimestamp`, purge-safe header fingerprints, CWE-319 TLS validation implemented & unit-tested; multi-hour live ClickHouse disk soak uncertified. |
| **DuckDB Embedded Storage Adapter** | `PARTIAL` | `DuckDbSinkAdapter.cs` (`DuckDB.NET.Data.Full` `1.5.6.1`); `DuckDbSinkAdapterTests.cs` | Implemented & unit-tested in `Tum.Log`; opt-in only, not wired as default `Tum.Siem.Server` query backend, soak uncertified. |

---

## 3. Threat Detection, Hunting, Incidents & Compliance

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **Sigma Rule Engine (22 Baseline Rules & Correlation)** | `IMPLEMENTED` | `SigmaRuleEngine.cs`, `SigmaCorrelationEngine.cs`, `SigmaRuleParser.cs`, `SigmaCorrelationParser.cs`, `SigmaRuleLoaderService.cs`, `rules/**/*.yml`; `SigmaRuleEngineTests.cs`, `SigmaCorrelationTests.cs`, `ExpandedSigmaRulesIntegrationTests.cs` | Custom YAML rule CRUD + persistence, Sigma v2 `event_count`/`value_count` temporal correlation, and ephemeral sandbox tester (`POST /api/sigma/rules/test`). |
| **Dynamic Risk Scoring (0–100)** | `IMPLEMENTED` | `DynamicRiskEngine.cs`, `ThreatAnalyticsEngine.cs`; `DynamicRiskEngineTests.cs`, `ThreatAnalyticsEngineTests.cs` | Contextual severity scoring from Sigma hits, threat vectors, and asset risk weights. |
| **Wave A: SCA Posture, OSV CVE & Passive FIM** | `IMPLEMENTED` | `PostureAndCveService.cs`, `EndpointDepthService.cs`, `PostureController.cs`, `FimController.cs`; `EndpointDepthFimCveTests.cs`, `PostureCveAndDuckDbTests.cs` | Fail-closed OSV.dev batch CVE lookup + runtime posture baseline evaluation. |
| **Wave B: Threat Hunting & 14-Tactic MITRE Matrix** | `IMPLEMENTED` | `ThreatHuntingService.cs`, `ThreatHuntingController.cs`; `WaveBThreatHuntingMitreTests.cs` | Queries authentic WORM ledger, Sigma engine, and agent fleet; 14 Enterprise tactics (`TA0043`–`TA0040`). |
| **Wave C: Compliance Evaluator & Cloud Connectors** | `IMPLEMENTED` | `ComplianceFrameworksService.cs`, `CloudConnectorsService.cs`, `ComplianceFrameworksController.cs`, `CloudConnectorsController.cs`; `WaveCComplianceAndConnectorsTests.cs` | Evaluates 5 frameworks honestly from live config/WORM/FIM state; SSRF-guarded external cloud/Docker audit pullers (fail closed if unconfigured). |
| **Incident Case Management** | `IMPLEMENTED` | `IncidentManagementService.cs`, `IncidentsController.cs`; `SiemOperationsTests.cs` | `open`, `investigating`, `contained`, `resolved`, `false_positive` lifecycle with analyst assignment & triage notes. |
| **Kernel eBPF Packet & File Tracing** | `IN_PROGRESS` | `EbpfPacketSniffer.cs`, `EbpfFileHookMonitor.cs`, `EbpfFileTracingService.cs`; `EbpfPacketSnifferTests.cs`, `EbpfFileHookMonitorTests.cs` | User-space simulated/prototype monitors only; no active Linux/Windows kernel eBPF probe attachment. |
| **Deployment Generator & AWS EC2 Driver** | `PARTIAL` | `DeploymentGeneratorService.cs`, `InfraOrchestratorService.cs`; `DeploymentGeneratorTests.cs`, `InfraOrchestrationTests.cs` | Generates Docker/Helm configs (`IMPLEMENTED`); AWS EC2 API provisioning returns fail-closed `[OFFLINE_UNCONFIGURED_CREDENTIALS]` (`PARTIAL`/`PLANNED`). |
| **SOAR Playbook Engine** | `PLANNED` | — | No automated playbook execution engine exists yet. |

---

## 4. Security, Identity, AI & Control Plane

| Feature | Status | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- |
| **RBAC (35 Permissions & Permission Groups)** | `IMPLEMENTED` | `Tum.Siem.Domain/Authorization/SiemPermissions.cs`, `AuthService.cs`, `UsersController.cs`; `tests/Tum.Log.Tests/RbacPermissionsTests.cs` | 35 permission codes, group CRUD, member inheritance, fail-closed checks protecting self-delete and last Administrator. |
| **OAuth 2.0 PKCE / RS256 OIDC & External SSO** | `IMPLEMENTED` | `OidcProviderService.cs`, `OidcFederationService.cs`, `OAuth2OidcController.cs`, `OidcFederationController.cs`; `OAuth2OidcTests.cs` | RFC 7636 S256 PKCE, JWKS (`/.well-known/jwks.json`), external IdP federation (Google/Microsoft/GitHub/Generic OIDC). |
| **PostgreSQL Control Plane & Atomic JSON Fallback** | `IMPLEMENTED` | `PostgresControlPlaneStore.cs` (`Npgsql 8.0.6`); `PostgresControlPlaneTests.cs` | Users, tokens, groups, alerts, incidents, agents persist atomically to JSON or PostgreSQL (`ConnectionStrings:AppDatabase`). |
| **OWASP ASVS Web Audit Trail** | `IMPLEMENTED` | `WebAuditMiddleware.cs`, `WebAuditService.cs`, `AuditController.cs`; `WebAuditTests.cs` | Separate hash-chained JSONL trail + critical mutation/403 mirroring into WORM ledger. |
| **Tenant Isolation (`TenantId` Multi-Tenancy)** | `PLANNED` | *(0 C# matches in `Tum.Siem.*` / `Tum.Log/`)* | Currently single-tenant / single-instance with RBAC. Per-tenant data isolation design is tracked in [`RBAC.md`](security/RBAC.md#3-permission-scope--tenant-isolation). |
| **BYOM AI Threat Analyzer (Local + Cloud)** | `PARTIAL` | `AiThreatAnalyzerService.cs`, `AiProviders`, `AiController.cs`; `AiThreatAnalyzerTests.cs` | Supports Ollama (local), OpenAI-compatible, Gemini, Anthropic with SSRF metadata blocking, PII re-sanitization, and prompt delimiter escaping; automated feedback/training loop is `PLANNED`. |
| **Live Stratum 1 NTP Time Sync** | `PLANNED` | `StatusController.cs:72-73` | Returns `NtpSynchronizedWith = null` rather than echoing static configuration. |
