# TUM-OpenSIEM Verified Feature Matrix

- **Baseline Branch:** `develop` (`4d6ab87` + `RFC-DOCS-001`)
- **Governance Standard:** [RFC-DOCS-001](RFC-DOCS-001.md) · [EI-VS v2.0.0](../GEMINI.md)

Every capability below uses the five mutually exclusive statuses defined in `RFC-DOCS-001`: `IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, `DEPRECATED`.

**Verification** states the strongest evidence behind the claim, so status is never read as more than it is: `Unit/Mock` (unit tests, fakes or stubs), `In-Process API` (the real HTTP pipeline or real sockets inside the test process), `Real Container` (exercised against the real dependency in a container, e.g. the CI ClickHouse job), `UI/Electron` (driven through the web or desktop UI), `Partial/No Live Proof` (only part is tested, or nothing runs it live). Rows that are not built yet (`PLANNED`) use `—`. `scripts/validate-docs.py` enforces the vocabulary and checks that every referenced test file exists.

---

## 1. Platform & Architecture Foundations

| Feature | Status | Verification | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **4-Layer Clean Architecture** | `IMPLEMENTED` | `Unit/Mock` | `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`; `tests/Tum.Log.Tests/CleanArchitectureTests.cs` (5 tests), `SiemServerArchitectureTests.cs` | Automated reflection & folder-boundary tests enforce strict `Server -> Infrastructure -> Application -> Domain` layering. |
| **Standalone Logging SDK (`Tum.Log`)** | `IMPLEMENTED` | `Unit/Mock` | `Tum.Log/Infrastructure/TumLogEngine.cs`; `tests/Tum.Log.Tests/TumLogEngineTests.cs`, `TumLogEnterpriseTests.cs` | Independently consumable engine for PII redaction, threat detection, and SHA-256 WORM JSONL chaining. |
| **Endpoint Agent (`Tum.Siem.Agent`)** | `IMPLEMENTED` | `Unit/Mock` | `Tum.Siem.Agent/Program.cs`; `tests/Tum.Log.Tests/EndpointAgentFimTests.cs`, `AgentInventoryCollectorTests.cs` | Heartbeats with SHA-256 token auth, OS inventory, SHA-256 File Integrity Monitoring (FIM), rotation-safe log tailing. |
| **Web Console (`Tum.Siem.Web`)** | `IMPLEMENTED` | `Partial/No Live Proof` | `Tum.Siem.Web/src/`; CI `Lint, Typecheck & Build (Tum.Siem.Web)` (`oxlint`, `tsc -b --noEmit`, `vite build`) | Bilingual Thai/English UI, tabular telemetry HUD, RBAC permission-gated views. |
| **Native AOT (`PublishAot`) Publishing** | `PARTIAL` | `Partial/No Live Proof` | `Tum.Log/Infrastructure/Serialization/TumLogJsonSerializerContext.cs`, `Tum.Siem.Infrastructure/Serialization/AotJson.cs`, `Tum.Siem.Server/Serialization/ServerAotJson.cs` | Source-generated JSON & `<IsAotCompatible>true</IsAotCompatible>` on SDK/Agent. The server and its infrastructure make no reflection-based `JsonSerializer` calls; `SourceGeneratedJsonContractTests` checks the generated contracts match reflection's. `PublishAot=true` is not enabled on `Tum.Siem.Server`: ASP.NET Core MVC controllers are not NativeAOT-supported on .NET 8, `IConfiguration` binding still uses reflection (the .NET 8 binding generator resets unset values to 0), and DuckDB.NET does not support it. |

---

## 2. Ingestion, Parsing & Storage

| Feature | Status | Verification | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **HTTP Log & Batch Ingestion** | `IMPLEMENTED` | `In-Process API` | `LogsController.cs`, `DecodersController.cs`, `AgentIngestController.cs`, `EventIngestionPipeline.cs`; `TumOpenSiemEndToEndTests.cs` | Enforces `[Authorize(Policy = ...)]` or constant-time `X-Agent-Token` authentication. |
| **Syslog Receiver (UDP/TCP)** | `IMPLEMENTED` | `In-Process API` | `SyslogListenerService.cs`, `SyslogFrameReader.cs`, `SyslogListenerOptions.cs`; `tests/Tum.Log.Tests/SyslogListenerTests.cs` | Bounded channel, RFC 5426 UDP & RFC 6587 TCP octet-counting/newline framing, 5s bounded shutdown drain. |
| **Log Decoder Pipeline** | `IMPLEMENTED` | `Unit/Mock` | `Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs`; `tests/Tum.Log.Tests/LogDecoderPipelineTests.cs` | Windows Event XML, Nginx/Apache Access, OpenSSH/Sudo, Firewall (UFW/iptables/pf), Syslog RFC 5424/3164; 32 KB ReDoS cap. |
| **OT Actuation Lock & OT Egress Policy** | `IMPLEMENTED` | `Unit/Mock` | `Tum.Siem.Infrastructure/Detection/OtActuationLock.cs`, `ContainmentApprovalService.cs`, `deploy/helm/tum-opensiem/templates/siem-ot-egress-networkpolicy.yaml`; `tests/Tum.Log.Tests/OtActuationLockTests.cs` | Containment targeting an OT asset (configured CIDR or host, or a device seen in recent `OT.*` telemetry) is `ot-safety-locked`: alert only, OT engineer hand-off, never approvable, and the lock is re-checked at approval. With `ot.protectedCidrs` set and `networkPolicy.enabled=true` on a CNI that enforces NetworkPolicy, the SIEM pods get no egress to those networks (unless another, additive policy allows them). The passive collector itself is documented, not built: see [OT_COLLECTOR_GATEWAY.md](ot/OT_COLLECTOR_GATEWAY.md). |
| **PII Redaction & Outbound Leak Shield** | `IMPLEMENTED` | `Unit/Mock` | `TumPiiSanitizer.cs`, `OutboundLeakDetector.cs`; `TumLogEnterpriseTests.cs` | Thai Citizen ID (Modulo-11), Credit Card (Luhn), Passport, Thai Phone, Email, JWT Bearer, JSON secret keys. |
| **AI Guard SDK & Telemetry (.NET)** | `IMPLEMENTED` | `In-Process API` | `TumAiGuard.cs`, `AiGuardController.cs`, `AiGuardEventDto.cs`; `AiGuardTelemetryTests.cs` | `TumAiGuard` (Tum.Log) checks prompts/responses/tool calls locally (PII + injection phrases; monitor/redact/block) and reports masked telemetry to `POST /api/ai-guard/events` (logs:ingest), where PII is re-sanitized and WORM + Sigma run. No other-language SDKs or client batching. See [AI_GUARD_TELEMETRY.md](features/AI_GUARD_TELEMETRY.md). |
| **Smart Sampling Governor** | `IMPLEMENTED` | `Unit/Mock` | `SmartSamplingGovernor.cs`; `tests/Tum.Log.Tests/SmartSamplingGovernorTests.cs` | Surge throttling of repetitive benign traffic **after** 100% WORM ledger persistence. |
| **WORM SHA-256 Merkle Ledger & PII Scrubber** | `IMPLEMENTED` | `Unit/Mock` | `TamperProofLogChain.cs`, `LedgerPiiScrubber.cs`, `LedgerCommand.cs`; `LedgerHashVersionTests.cs`, `LedgerPiiScrubberTests.cs`, `TamperProofLogChainBoundedWindowTests.cs` | Versioned entry hashing (`v1`/`v2`), binary Merkle tree, streaming disk verification/export, `ledger scrub-raw-pii` CLI. External legal certification is `PLANNED`. |
| **ClickHouse Write Replicator & Query Pushdown** | `PARTIAL` | `Real Container` | `ClickHouseSinkAdapter.cs`, `ColumnarLedgerReplicator.cs`, `LedgerFileReader.cs`, `ClickHouseQueryTranslator.cs`; `ClickHouseStorageWiringTests.cs`, `ClickHouseQueryTests.cs`, `ClickHouseLiveIntegrationTests.cs` (CI live server) | `ReplacingMergeTree` + `FINAL` queries, multi-format `ParseStoredTimestamp`, purge-safe header fingerprints, CWE-319 TLS validation implemented & unit-tested; multi-hour live ClickHouse disk soak uncertified. |
| **DuckDB Embedded Storage Adapter** | `PARTIAL` | `Unit/Mock` | `DuckDbSinkAdapter.cs` (`DuckDB.NET.Data.Full` `1.5.6.1`); `DuckDbSinkAdapterTests.cs` | Implemented & unit-tested in `Tum.Log`; opt-in only, not wired as default `Tum.Siem.Server` query backend, soak uncertified. |

---

## 3. Threat Detection, Hunting, Incidents & Compliance

| Feature | Status | Verification | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **Sigma Rule Engine (22 Baseline Rules & Correlation)** | `IMPLEMENTED` | `Unit/Mock` | `SigmaRuleEngine.cs`, `SigmaCorrelationEngine.cs`, `SigmaRuleParser.cs`, `SigmaCorrelationParser.cs`, `SigmaRuleLoaderService.cs`, `rules/**/*.yml`; `SigmaRuleEngineTests.cs`, `SigmaCorrelationTests.cs`, `ExpandedSigmaRulesIntegrationTests.cs` | Custom YAML rule CRUD + persistence, Sigma v2 `event_count`/`value_count` temporal correlation, and ephemeral sandbox tester (`POST /api/sigma/rules/test`). |
| **Dynamic Risk Scoring (0–100)** | `IMPLEMENTED` | `Unit/Mock` | `DynamicRiskEngine.cs`, `ThreatAnalyticsEngine.cs`; `DynamicRiskEngineTests.cs`, `ThreatAnalyticsEngineTests.cs` | Contextual severity scoring from Sigma hits, threat vectors, and asset risk weights. |
| **Wave A: SCA Posture, OSV CVE & Passive FIM** | `IMPLEMENTED` | `In-Process API` | `PostureAndCveService.cs`, `EndpointDepthService.cs`, `PostureController.cs`, `FimController.cs`; `EndpointDepthFimCveTests.cs`, `PostureCveAndDuckDbTests.cs` | Fail-closed OSV.dev batch CVE lookup + runtime posture baseline evaluation. |
| **Wave B: Threat Hunting & 14-Tactic MITRE Matrix** | `IMPLEMENTED` | `In-Process API` | `ThreatHuntingService.cs`, `ThreatHuntingController.cs`; `WaveBThreatHuntingMitreTests.cs` | Queries authentic WORM ledger, Sigma engine, and agent fleet; 14 Enterprise tactics (`TA0043`–`TA0040`). |
| **Wave C: Compliance Evaluator & Cloud Connectors** | `IMPLEMENTED` | `In-Process API` | `ComplianceFrameworksService.cs`, `CloudConnectorsService.cs`, `ComplianceFrameworksController.cs`, `CloudConnectorsController.cs`; `WaveCComplianceAndConnectorsTests.cs` | Evaluates 6 security frameworks (incl. ISO/IEC 27001:2022 Annex A) honestly from live config/WORM/FIM state; SSRF-guarded external cloud/Docker audit pullers (fail closed if unconfigured). |
| **Incident Case Management** | `IMPLEMENTED` | `Unit/Mock` | `IncidentManagementService.cs`, `IncidentsController.cs`; `SiemOperationsTests.cs` | `open`, `investigating`, `contained`, `resolved`, `false_positive` lifecycle with analyst assignment & triage notes. |
| **Kernel eBPF Packet & File Tracing** | `IN_PROGRESS` | `Partial/No Live Proof` | `EbpfPacketSniffer.cs`, `EbpfFileHookMonitor.cs`, `EbpfFileTracingService.cs`; `EbpfPacketSnifferTests.cs`, `EbpfFileHookMonitorTests.cs` | User-space simulated/prototype monitors only; no active Linux/Windows kernel eBPF probe attachment. |
| **Deployment Generator & AWS EC2 Driver** | `PARTIAL` | `Partial/No Live Proof` | `DeploymentGeneratorService.cs`, `InfraOrchestratorService.cs`; `DeploymentGeneratorTests.cs`, `InfraOrchestrationTests.cs` | Generates Docker/Helm configs (`IMPLEMENTED`); AWS EC2 API provisioning returns fail-closed `[UNIMPLEMENTED_AWS_EC2_SDK]` (`PARTIAL`/`PLANNED`). |
| **SOAR Playbook Engine** | `PLANNED` | — | — | No automated playbook execution engine exists yet. |

---

## 4. Security, Identity, AI & Control Plane

| Feature | Status | Verification | Code Evidence | Notes & Boundaries |
| :--- | :--- | :--- | :--- | :--- |
| **Key Custody & Signed Ledger Checkpoints** | `PARTIAL` | `In-Process API` | `IKeyCustody.cs`, `SoftwareKeyCustody.cs`, `LedgerCheckpointController.cs`; `LedgerCheckpointTests.cs` | Evidence signing goes through the `IKeyCustody` port: a software ECDSA P-256 key (`Siem:KeyCustody:KeyPath`, owner-only file on Unix, never overwritten) signs ledger checkpoints (`POST /api/audit/ledger-checkpoint`, verifiable offline with the returned public key). A hardware HSM / PKCS#11 / KMS custodian is `PLANNED` and plugs into the same port; JWT and receipt HMAC keys still come from configuration. |
| **RBAC (35 Permissions & Permission Groups)** | `IMPLEMENTED` | `In-Process API` | `Tum.Siem.Domain/Authorization/SiemPermissions.cs`, `AuthService.cs`, `UsersController.cs`; `tests/Tum.Log.Tests/RbacPermissionsTests.cs` | 35 permission codes, group CRUD, member inheritance, fail-closed checks protecting self-delete and last Administrator. |
| **OAuth 2.0 PKCE / RS256 OIDC & External SSO** | `IMPLEMENTED` | `Unit/Mock` | `OidcProviderService.cs`, `OidcFederationService.cs`, `OAuth2OidcController.cs`, `OidcFederationController.cs`; `OAuth2OidcTests.cs` | RFC 7636 S256 PKCE, JWKS (`/.well-known/jwks.json`), external IdP federation (Google/Microsoft/GitHub/Generic OIDC). |
| **PostgreSQL Control Plane & Atomic JSON Fallback** | `IMPLEMENTED` | `Unit/Mock` | `PostgresControlPlaneStore.cs` (`Npgsql 8.0.6`); `PostgresControlPlaneTests.cs` | Users, tokens, groups, alerts, incidents, agents persist atomically to JSON or PostgreSQL (`ConnectionStrings:AppDatabase`). |
| **OWASP ASVS Web Audit Trail** | `IMPLEMENTED` | `In-Process API` | `WebAuditMiddleware.cs`, `WebAuditService.cs`, `AuditController.cs`; `WebAuditTests.cs` | Separate hash-chained JSONL trail + critical mutation/403 mirroring into WORM ledger. |
| **Tenant Isolation (`TenantId` Multi-Tenancy)** | `PLANNED` | — | *(0 C# matches in `Tum.Siem.*` / `Tum.Log/`)* | Currently single-tenant / single-instance with RBAC. Per-tenant data isolation design is tracked in [`RBAC.md`](security/RBAC.md#3-permission-scope--tenant-isolation). |
| **BYOM AI Threat Analyzer (Local + Cloud)** | `PARTIAL` | `In-Process API` | `AiThreatAnalyzerService.cs`, `AiProviders`, `AiController.cs`; `AiThreatAnalyzerTests.cs` | Supports Ollama (local), OpenAI-compatible, Gemini, Anthropic with SSRF metadata blocking, PII re-sanitization, and prompt delimiter escaping; automated feedback/training loop is `PLANNED`. |
| **Live NTP Time Sync (Stratum Check)** | `IMPLEMENTED` | `Unit/Mock` | `NtpTimeSyncService.cs`, `StatusController.cs`; `NtpTimeSyncTests.cs` | Periodic SNTP query of `Siem:NtpServerHost`; reports offset, stratum and leap state, flags drift over 1 s or an unsynchronized stratum; `/api/status` reports `NtpSynchronizedWith` only for a fresh synchronized check. Feeds ISO 27001 A.8.17. |
| **HSM Key Custody & FIPS Mode** | `PARTIAL` | `Unit/Mock` | `CryptoPosture.cs`, `ComplianceFrameworksService.cs`; `WaveCComplianceAndConnectorsTests.cs` | FIPS 140-approved algorithms only (SHA-256, HMAC-SHA256, AES-256-GCM, RS256) and OS FIPS-mode detection (Linux kernel flag, Windows policy) reported as ISO 27001 A.8.24 evidence (`IMPLEMENTED`); HSM / PKCS#11 key custody is `PLANNED` (keys come from configuration or environment). |
