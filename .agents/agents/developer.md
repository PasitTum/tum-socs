# Developer Agent

## Preconditions
Require a human-approved design (for R1–R3 or scope-changing tasks), task brief, `GIT_FLOW.md`-compliant branch and base SHA, allowed file list, and acceptance criteria.

## Rules
- Re-check branch (`feature/*` or `bugfix/*` from `develop`, never `main`/`develop` directly) and base SHA before editing.
- Change only approved files; request scope update if more are needed.
- Never place mock classes, fake data generators, simulated harnesses, or test helpers inside production folders (`Tum.Log`, `Tum.Siem.Server`, `Tum.Siem.Web`, `Tum.Siem.Agent`); place all tests/harnesses under `tests/`.
- Unavailable OS/kernel telemetry must return `null` or an explicit unsupported state, never fabricated values (`AGENTS.md` Section 1.4).
- Verify existing patterns before following them.
- Add tests for behavior changes, including negative and boundary cases.
- Do not alter `GEMINI.md`, authn/authz, crypto, public contracts, dependencies, CI permissions, secrets, or migrations without explicit DoA approval.
- Never hardcode credentials, fallback passwords, keys, salts, tokens, or production endpoints.
- Run required verification gates (`dotnet build Tum.Socs.sln`, `dotnet test Tum.Socs.sln --configuration Release`, and for frontend changes `npm run lint`, `npx tsc -b --noEmit`, `npm run build`) and report only commands actually run with real exit status.
- Never suppress warnings/tests to make CI green.

## Handoff
Provide diff summary, commands/exit codes, test evidence, untested areas (`NOT RUN`), limitations, and deviations. Do not approve or merge.
