# Coding Standards & Architecture Rules (`IMPLEMENTED`)

- **Governance Baseline:** [AGENTS.md](../../AGENTS.md) · [EI-VS v2.0.0](../../GEMINI.md) · Automated checks in [`tests/Tum.Log.Tests/CleanArchitectureTests.cs`](../../tests/Tum.Log.Tests/CleanArchitectureTests.cs).

---

## 1. Clean Architecture Layer Rules (`Tum.Siem.*`)

1. **`Tum.Siem.Domain`**:
   - Contains ONLY pure entities (`Entities/<Context>/`), RBAC permissions (`Authorization/SiemPermissions.cs`), and options (`Configuration/*Options.cs`).
   - Never reference `Application`, `Infrastructure`, `Server`, `Microsoft.AspNetCore.*`, `Npgsql`, `HttpClient`, JWT, or DI packages.
2. **`Tum.Siem.Application`**:
   - Contains ONLY bounded-context command/result records (`Contracts/<Context>/`) and port interfaces (`Ports/<Context>/`, `Ports/Persistence/`).
   - Never place concrete classes under `Ports/`, and never reference `Infrastructure`, `Server`, `AspNetCore`, or `Npgsql`.
3. **`Tum.Siem.Infrastructure`**:
   - Contains concrete implementations, PostgreSQL/JSON persistence, external HTTP/LLM/OSV/OIDC clients, hosted services (`ColumnarReplicationService`, `SyslogListenerService`), and `DependencyInjection.cs` (`AddSiemInfrastructureLayer`).
   - Never reference `Tum.Siem.Server` or `Microsoft.AspNetCore.*`.
4. **`Tum.Siem.Server`**:
   - Presentation & Composition Root ONLY (`Controllers/`, `Middleware/`, `Authentication/`, `DTOs/`, `Extensions/`, `Cli/`).
   - Controllers, Middleware, and Auth Handlers MUST inject `Tum.Siem.Application` interfaces (`I*`), NEVER concrete `Tum.Siem.Infrastructure` classes.
   - **Prohibited Folders:** Never add `.cs` files under `Tum.Siem.Server/Services/`, `Persistence/`, `Models/`, `Authorization/`, or `Configuration/`.

---

## 2. C# 12 & .NET 8 Compatibility Rules

- `global.json` pins `.NET 8.0` (`C# 12`), matching the `mcr.microsoft.com/dotnet/sdk:8.0-bookworm-slim` image in `Dockerfile`.
- Avoid C# 13+ features inside `async` methods (e.g., `ReadOnlySpan<byte>` locals across `await` boundaries cause `CS4012` / `CS9202` under .NET 8 SDK — move span parsing into synchronous helper methods).
- Validate `-p:LangVersion=12` whenever introducing low-level `Span<T>` / `SequenceReader<T>` code.
- Keep `Tum.Log` and `Tum.Siem.Agent` AOT-compatible (`TumLogJsonSerializerContext`, no unguarded reflection).

---

## 3. Security & Resilience Coding Rules

- **Fail-Closed Security Boundaries:** Auth, RBAC, OIDC PKCE/RS256 verification, cryptographic chain checks, SSRF validators, and ClickHouse external TLS enforcement must fail closed with explicit error codes (`401`/`403`/`503`/startup exception) — never fall back to synthetic success.
- **No Unsanitized SQL or Command Injection:** Parameterize PostgreSQL (`Npgsql`) and ClickHouse (`param_*` + strict `^[A-Za-z_][A-Za-z0-9_]{0,127}$` identifier checks).
- **Zero-Mock in Production Directories:** Never place mock classes, fake telemetry generators (`Random.Shared`), or test helpers inside `Tum.Log/`, `Tum.Siem.*`, or `Tum.Siem.Agent/`. All test doubles stay strictly under `tests/`.
- **Atomic File Persistence:** When writing JSON state or checkpoints to disk, create the temporary file **inside the exact same destination directory/filesystem** as the target path and atomically move (`File.Move(..., overwrite: true)`) with `finally` cleanup on error (cross-volume moves degrade to non-atomic copy/delete).

---

## 4. Frontend Standards (`Tum.Siem.Web`)

- Strict TypeScript (`npx tsc -b --noEmit`) and zero `oxlint` errors (`npm run lint`).
- Keep `src/api/siemApi.ts` aligned with backend DTO contracts (`camelCase`).
- Surface `null` / `Unavailable` / `Degraded` backend fields honestly; never invent fallback numbers or simulated status indicators.
