# GitHub Copilot & IDE Agent Instructions (`TUMOhm/tum-socs`)

Follow [`AGENTS.md`](../AGENTS.md), [`GEMINI.md`](../GEMINI.md) (`EI-VS v2.0.0`), and [`RFC-DOCS-001`](../docs/RFC-DOCS-001.md) on every change:

1. **Enforce 4-Layer Clean Architecture (`Tum.Siem.*`):**
   - Dependency direction is strictly inward: `Tum.Siem.Server -> Tum.Siem.Infrastructure -> Tum.Siem.Application -> Tum.Siem.Domain` (+ standalone `Tum.Log` and `Tum.Siem.Agent`).
   - Controllers, Middleware, and Auth handlers in `Tum.Siem.Server` must inject `Tum.Siem.Application.Ports.*` interfaces (`I*`), never concrete `Tum.Siem.Infrastructure` types.
   - **Never** add `.cs` files under `Tum.Siem.Server/Services/`, `Persistence/`, `Models/`, `Authorization/`, or `Configuration/`.
2. **C# 12 / .NET 8 Compatibility:** `global.json` and `Dockerfile` build with `.NET 8.0 SDK` (`C# 12`). Keep `ReadOnlySpan<T>` / `SequenceReader<T>` locals inside synchronous helpers rather than across `await` boundaries.
3. **Zero-Mock in Production Projects:** Never add mocks, stubs, or fake telemetry generators inside `Tum.Log/`, `Tum.Siem.*`, or `Tum.Siem.Agent/`. Place all test doubles strictly under `tests/`.
4. **Fail-Closed Security Boundaries:** Never weaken authorization (`SiemPermissions`), OIDC PKCE/RS256 validation, WORM ledger integrity checks, SSRF metadata blocklists, or CWE-319 ClickHouse TLS validation.
5. **Documentation Honesty (`RFC-DOCS-001`):** Always tag feature status accurately (`IMPLEMENTED`, `PARTIAL`, `IN_PROGRESS`, `PLANNED`, `DEPRECATED`) and match source reality (`TenantId` multi-tenancy is `PLANNED`; kernel eBPF probes are `IN_PROGRESS`; DuckDB is `PARTIAL`).
6. **Pre-PR Verification Gate:**
   - Backend: `dotnet build Tum.Socs.sln -c Release && dotnet test Tum.Socs.sln --configuration Release --no-build`
   - Frontend (`Tum.Siem.Web/`): `npm run lint`, `npx tsc -b --noEmit`, `npm run build`
   - Docs: `python scripts/validate-docs.py` (requires PyYAML; run `python scripts/validate-docs.py --self-test` after modifying validator logic)
