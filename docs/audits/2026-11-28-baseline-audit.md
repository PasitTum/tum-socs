# TUM-OpenSIEM Baseline Audit — Verified Local Pass

- Audit ID: `TUM-AUDIT-2026-11-28-01`
- Repository: `PasitTum/tum-socs` (`D:\TUM\tum-socs`)
- Branch: `main`
- Commit SHA: `90afaf7acd12d12e74f42118aa64175cc3fa7c5a`
- Date: `2026-11-28`
- Mode: `READ-ONLY` local inspection + local build/test/lint execution (no source edits)
- Governance Baseline: `GEMINI.md` (EI-VS v2.0.0) & `AGENTS.md`

## Executive summary
Re-verification of the earlier static GitHub API audit against local `main` (`90afaf7`) shows that several earlier findings (`F-001` fixed signing key, `F-002` missing auth middleware/attributes, `F-003` wildcard CORS, `F-004` literal ClickHouse password in `docker-compose.yml`, `F-005` missing frontend CI, `F-006` missing `Dockerfile` build context) have been remediated in recent PRs (`#21`, `#30`–`#33`, etc.). Local `.NET` build/tests (`259/259` passed) and `Tum.Siem.Web` lint/typecheck/build all pass. However, **hardcoded fallback bootstrap passwords remain in `AuthService.cs`**, SAST/secret/container scanning are absent from CI, and runtime container/soak/compliance validations remain **NOT RUN**.

## Scope and exclusions
- **Included:** `Tum.Socs.sln` (`Tum.Log`, `Tum.Siem.Server`, `Tum.Siem.Agent`, `tests/Tum.Log.Tests`), `Tum.Siem.Web`, `docker-compose.yml`, `Dockerfile`, `.github/workflows/ci.yml`, `GEMINI.md`, `AGENTS.md`, `README.md`, `PRODUCT.md`, `DESIGN.md`.
- **Excluded / Not Run:** Live Docker Compose runtime stack, live ClickHouse/PostgreSQL integration, SAST/Gitleaks/Trivy scans, penetration testing, 24h disk-flushed soak execution, and legal compliance certification.

## Verified architecture
- Solution `Tum.Socs.sln` targets `.NET 8` (`Tum.Log` conditionally multi-targets `.NET 10` when `NET10_SDK=true`) and includes `Tum.Siem.Agent` (standalone Native-AOT-compatible endpoint agent).
- `Tum.Siem.Server` wires `UseCors()`, `UseAuthentication()`, `WebAuditMiddleware`, and `UseAuthorization()` (`WebApplicationExtensions.cs:31-35`), with Bearer token auth (`BearerTokenAuthenticationHandler`), 35 granular RBAC policies (`SiemPermissions.cs`), OAuth2/OIDC + PKCE (`OAuth2OidcController`), external OIDC federation (`OidcFederationController`), and optional PostgreSQL control-plane persistence (`PostgresControlPlaneStore` via `Npgsql 8.0.6`).
- `Tum.Log` integrates `DuckDB.NET.Data.Full` `1.5.6.1` (`DuckDbSinkAdapter.cs`), ClickHouse HTTP sink (`ClickHouseSinkAdapter`), SHA-256 WORM JSONL Merkle chain (`TamperProofLogChain`), and 20 baseline Sigma rules (`rules/`).
- `Tum.Siem.Web` uses React 19, Vite 8, TypeScript, Tailwind CSS v4, `oxlint`, and Electron 45 desktop packaging.
- PR review automation is configured via `.coderabbit.yaml`, `.sourcery.yaml`, and `docs/AI_CODE_REVIEW_STRATEGY.md`; `.agents/skills/` contains `design-lab`.

## Findings

### F-001 — Seeded fallback bootstrap passwords remain (Signing secret resolved)
- **Severity:** High; **Confidence:** Confirmed (`Verified`).
- **Evidence:**
  - *Resolved part:* `Tum.Siem.Server/Services/AuthService.cs:252-272` (`ResolveSigningKey`) reads `Auth:SigningKey` or `TUM_AUTH_SECRET`, or generates an ephemeral 256-bit CSPRNG key (`RandomNumberGenerator.GetBytes(32)`). No fixed signing secret exists in source.
  - *Open part:* `Tum.Siem.Server/Services/AuthService.cs:288-308` (`CollectConfiguredBootstrapUsers`) still falls back to hardcoded literal passwords for `admin`, `analyst`, and `auditor` when `Auth:*Password` / `TUM_*_PASSWORD` are unset and the user registry/store does not yet contain those usernames.
- **Impact:** Fresh deployments started without overriding bootstrap env vars/config expose predictable default credentials.
- **Remediation:** Fail closed in Production when no bootstrap credentials or persisted users are configured; check git history for any previously committed secrets and rotate if reused; add negative tests asserting no default passwords in Production.

### F-002 — Core API authorization resolved; `[AllowAnonymous]` surface needs hardening review
- **Severity:** Medium (Hardening); **Confidence:** Confirmed (`Verified` static attribute inventory).
- **Evidence:** `WebApplicationExtensions.cs:31-35` enables authentication and authorization; `LogsController.cs` and all administrative/operational controllers enforce `[Authorize]` + `SiemPermissions.*` policies. Remaining `[AllowAnonymous]` endpoints: `AuthController.Login`, `StatusController.GetStatus`, `OAuth2OidcController` (discovery/JWKS/authorize/token/revoke), `OidcFederationController` (`providers`/`login`/`callback`), and agent endpoints (`AgentIngestController`, `AgentsController.Heartbeat`, `EndpointDepthController.IngestInventory`/`IngestFimSnapshot`) which manually verify `X-Agent-Token`.
- **Impact:** Unauthenticated endpoints lack visible rate-limiting / brute-force middleware in inspected pipeline; `StatusController.GetStatus` exposes `LastTamperProofHash`, `GlobalMerkleRoot`, `ControlPlaneBackend`, and `ActiveSigmaRules` without authentication.
- **Remediation:** Add rate limiting / lockout protections for login, OAuth2, and agent-token endpoints; review whether `/api/status` should redact internal details when unauthenticated.

### F-003 — Wildcard CORS default (Resolved)
- **Severity:** Informational / Closed; **Confidence:** Confirmed (`Verified`).
- **Evidence:** `Tum.Siem.Server/appsettings.json:13-16` sets `CorsOrigins` to `["http://localhost:5173", "http://localhost:5200"]`; `ServiceCollectionExtensions.cs:227-247` explicitly filters `"*"` and calls `WithOrigins(...)`. Production deployments must override `Siem:CorsOrigins` to real origins.

### F-004 — Literal ClickHouse password in `docker-compose.yml` (Resolved; verify git history)
- **Severity:** Low (Residual history check); **Confidence:** Confirmed (`Verified`).
- **Evidence:** `docker-compose.yml:29, 67` now enforces `${CLICKHOUSE_PASSWORD:?Set CLICKHOUSE_PASSWORD in .env or environment}`.
- **Remediation:** Audit git history for earlier literal values and confirm rotation if ever used outside local dev.

### F-005 — CI covers .NET, Web, and Helm/Scripts; lacks SAST, Secret, and Container scans
- **Severity:** Medium; **Confidence:** Confirmed (`Verified`).
- **Evidence:** `.github/workflows/ci.yml` executes `dotnet-build-and-test` (including `dotnet list ... --vulnerable`), `web-lint-typecheck-build` (`npm ci`, `npm audit --audit-level=high`, `oxlint`, `tsc -b --noEmit`, `npm run build`), and `infra-and-scripts-check` (`helm lint/template`, JS/Bash/PS syntax). No SAST (CodeQL/Semgrep), dedicated secret scan (Gitleaks), container scan (Trivy), or `dotnet format --verify-no-changes` job is present.
- **Remediation:** Add staged SAST, secret scanning, container scanning, and formatting verification after baseline false-positive triage.

### F-006 — Docker Compose static config resolved; runtime smoke test unverified
- **Severity:** Medium; **Confidence:** `Inferred` / `NOT RUN`.
- **Evidence:** `docker-compose.yml:47-50` specifies `build: context: ., dockerfile: Dockerfile`; `Dockerfile` defines a 3-stage non-root build (`ENTRYPOINT ["dotnet", "Tum.Siem.Server.dll"]`). Container startup was not executed here.
- **Remediation:** Run `docker compose config` and full isolated container smoke test (`clickhouse` + `tum-siem-appliance` `/health`).

### F-007 — Performance/compliance calibration & DuckDB documentation drift
- **Severity:** Medium; **Confidence:** Confirmed (`Verified` doc drift; benchmarks `NOT RUN`).
- **Evidence:** `README.md` now includes the CTA-RI Audit Notice clarifying that 8.8M EPS is an ~11ms RAM-only RingBuffer burst and no third-party statutory/ISO 27001 certification exists. However, `README.md:40, 63, 92` still labels DuckDB `[IN-PROGRESS / PLACEHOLDER]` while `Tum.Log/Tum.Log.csproj:41` references `DuckDB.NET.Data.Full` `1.5.6.1` (`DuckDbSinkAdapter.cs`).
- **Remediation:** Execute `tests/benchmarks/run-disk-flushed-soak.ps1` per EI-VS Rule 5, update `README.md` DuckDB status after verifying E2E behavior, and conduct formal legal/compliance control mapping.

## Claims requiring evidence
| Claim | Source | Evidence available | Status | Required validation |
|---|---|---|---|---|
| 8.8M EPS / 737k EPS/core | `README.md`, `TumSiemThroughputBenchmarkTests.cs` | Calibrated as RAM-only micro-benchmark in `README.md` | Qualified / Disk soak unverified | Run `run-disk-flushed-soak.ps1` with hardware specs & 95% CI |
| Thai CCA Sec 26 / PDPA / ISO 27001 | `README.md`, `ComplianceFrameworksService` | SHA-256 WORM chain & PII masking implemented; uncertified | Engineering prototype / Uncertified | External legal & compliance audit |
| Multi-stage Docker Appliance runtime | `Dockerfile`, `docker-compose.yml` | Static definitions verified | `NOT RUN` | `docker compose up` smoke test + health probe |

## Verification matrix
| Check | Command / Tool | Result | Evidence |
|---|---|---|---|
| Local source & config inspection | File inspection at `90afaf7` | **PASS** | `Tum.Socs.sln`, controllers, CI, Docker, governance files inspected |
| .NET solution build | `dotnet build Tum.Socs.sln` | **PASS** | 0 Warning(s), 0 Error(s) |
| .NET automated test suite | `dotnet test Tum.Socs.sln --configuration Release --no-restore` | **PASS** | 259/259 Passed, 0 Failed, 0 Skipped (15 s) |
| Frontend lint | `npm run lint` (`oxlint`) in `Tum.Siem.Web` | **PASS** | 0 warnings, 0 errors (53 files, 116 rules) |
| Frontend typecheck & build | `npx tsc -b --noEmit` & `npm run build` | **PASS** | `tsc -b` + `vite build` succeeded (2089 modules) |
| Docker Compose runtime smoke test | — | **NOT RUN** | — |
| Live PostgreSQL / ClickHouse integration | — | **NOT RUN** | — |
| SAST / Secret / Container scan | — | **NOT RUN** | — |
| Benchmark soak reproduction | — | **NOT RUN** | — |
| Legal / Compliance assessment | — | **NOT RUN** | — |

## Prioritized backlog
1. **P0:** Remove hardcoded fallback bootstrap passwords in `AuthService.cs:288-308`; audit git history for prior secrets; review `[AllowAnonymous]` rate-limiting & `/api/status` exposure.
2. **P1:** Harmonize and integrate AI workflow files (`D:\tum-ai-development-workflow-v1`) on a `develop`-based branch per `GIT_FLOW.md` without overwriting `GEMINI.md` or `AGENTS.md` CTA rules.
3. **P2:** Add SAST, secret scanning, container scanning, and `dotnet format --verify-no-changes` to `.github/workflows/ci.yml`.
4. **P3:** Execute Docker Compose smoke test, live DB integration tests, `run-disk-flushed-soak.ps1`, and fix `README.md` DuckDB doc drift.

## Residual risks & Limitations
- Live database persistence (`PostgreSQL` / `ClickHouse`), runtime container networking, and multi-hour WORM disk-flush durability were not exercised in this pass.
- Passing unit tests and static inspection do not constitute penetration testing or statutory compliance certification.
