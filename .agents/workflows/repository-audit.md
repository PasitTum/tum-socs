# Repository Baseline Audit

## Mode
Read-only against source code. Do not modify source, configuration, dependencies, workflows, issues, or branches during audit. Local build/test commands may be executed in an isolated workspace and must be reported with exact exit codes and counts.

## Workstreams
1. **Inventory:** Branches (`GIT_FLOW.md`), commit SHA, PRs/issues, solution layout (`Tum.Log`, `Tum.Siem.Server`, `Tum.Siem.Agent`, `Tum.Siem.Web`, `tests/`), languages, build/test commands.
2. **Architecture:** Entry points, DI wiring, routes, storage (WORM JSONL, ClickHouse, DuckDB, PostgreSQL), ingestion, Sigma detection, authn/authz/OIDC.
3. **Build/tests:** Inspect `.github/workflows/ci.yml` and execute local build/test/lint where available; clearly distinguish static inspection from executed verification.
4. **Security:** Secrets/fallback passwords, authn/authz (`SiemPermissions` + `[AllowAnonymous]` surface), CORS, input validation, crypto, dependencies, `Dockerfile`/`docker-compose.yml`/Helm, CI permissions.
5. **SIEM & EI-VS semantics:** Event integrity, backpressure, timestamps, retention, tamper evidence, Sigma behavior (FP/FN), zero-mock in production folders (`AGENTS.md` Section 1.4), fail-closed boundaries (`GEMINI.md` Rule 2).
6. **Claims:** Map `README.md` / `PRODUCT.md` claims to implementation and reproducible evidence per EI-VS Rule 5; flag documentation drift explicitly; unverified does not mean false.
7. **Governance:** License (`LICENSE` vs `.csproj`), contribution (`CONTRIBUTING.md`), branch strategy (`GIT_FLOW.md`), disclosure (`SECURITY.md`), AI review controls (`.coderabbit.yaml`, `.sourcery.yaml`).

## Outputs
Executive summary with branch and Commit SHA; verified architecture map; findings with severity/confidence/evidence/impact/remediation; claims needing proof; verification matrix (`PASS`/`FAIL`/`NOT RUN`); prioritized backlog; limitations.

## Severity
- **Critical:** Unauthenticated sensitive access, exposed signing keys/default credentials in active path, tenant bypass, destructive integrity failure.
- **High:** Exploitable weakness, fallback production credentials, or core SIEM correctness/EI-VS Tier 1 violation.
- **Medium:** Material reliability, hardening, doc drift, or CI coverage gap.
- **Low:** Maintainability/minor documentation.

Never include secret values in reports (cite file paths/lines and describe patterns only, or mask). Treat public-history credentials as compromised.
