# ADR-001: 4-Layer Clean Architecture Split (`IMPLEMENTED`)

- **Status:** `IMPLEMENTED` (merged to `develop` in PR #46, `4d6ab87`)
- **Governance:** [RFC-DOCS-001](../../RFC-DOCS-001.md) · [AGENTS.md](../../../AGENTS.md)

## Context

Previously, `Tum.Siem.Server` mixed presentation (`Controllers`, `Middleware`, `DTOs`), business logic (`Services/*`), domain entities & permissions (`Models/*`, `Authorization/*`), options (`Configuration/*`), and PostgreSQL access (`Persistence/*`) in one Web project. Controllers could bypass service boundaries, domain entities depended on `Microsoft.AspNetCore` / `Npgsql` packages, and AI coding agents repeatedly placed new services in flat `Tum.Siem.Server/Services/`.

## Decision

Split `Tum.Siem.Server` into four strict layers alongside standalone `Tum.Log` and `Tum.Siem.Agent`:
1. `Tum.Siem.Domain`: pure entities, RBAC `SiemPermissions`, and strongly-typed options.
2. `Tum.Siem.Application`: bounded-context service interfaces (`Ports/*`), persistence ports (`IControlPlaneStore`), and pure contracts (`Contracts/*`).
3. `Tum.Siem.Infrastructure`: concrete implementations, `PostgresControlPlaneStore`, `SyslogListenerService`, `ColumnarReplicationService`, and `AddSiemInfrastructureLayer`.
4. `Tum.Siem.Server`: thin Web API & CLI Presentation / Composition Root (`Controllers/`, `Middleware/`, `Authentication/`, `DTOs/`, `Extensions/`, `Cli/`).

Enforce boundaries automatically using `tests/Tum.Log.Tests/CleanArchitectureTests.cs` (reflection + directory guardrails) so violations fail CI immediately.

## Consequences

- **Positive:** Domain & Application remain completely decoupled from ASP.NET Core, HTTP, and PostgreSQL; new PRs cannot silently reintroduce flat services under `Tum.Siem.Server/`.
- **Trade-off:** Requires defining an `Application` port interface and DI registration when adding new server capabilities, and updating `CleanArchitectureTests` if top-level server layers change intentionally.
