# AI-Assisted Development Workflow (`IMPLEMENTED`)

- **Governance Baseline:** [`AGENTS.md`](../../AGENTS.md) · [`GIT_FLOW.md`](../../GIT_FLOW.md) · [`.agents/workflows/`](../../.agents/workflows/feature-development.md)

---

## 1. Semi-Autonomous Multi-Model SDLC

```mermaid
flowchart LR
    REQ["1. Task Brief & Scope Check"] --> AUDIT["2. Repo & Source Audit"]
    AUDIT --> APPROVE_PRE["3. Design Approval (R1-R3 per DoA)"]
    APPROVE_PRE --> IMPL["4. Feature Branch Off develop"]
    IMPL --> VERIFY["5. Local Build, 412+ Tests & Web Checks"]
    VERIFY --> PR["6. PR to develop (CodeRabbit + CI + CodeQL + Trivy)"]
    PR --> FIX["7. Resolve Valid Review Findings"]
    FIX --> HUMAN["8. Human Review & Merge Governance"]
```

---

## 2. Mandatory Operating Protocol for AI Agents

1. **Read Before Editing:** Inspect target `.csproj`, Clean Architecture ports/implementations, tests, and recent `develop` history before proposing changes. Never assume a class, endpoint, or config flag exists without verifying it.
2. **Respect Clean Architecture & Zero-Mock Rules:** Write new domain logic inside `Tum.Siem.Domain`/`Application`/`Infrastructure` and place all tests/mocks under `tests/`.
3. **Never Bypass Verification:** Run `dotnet build Tum.Socs.sln -c Release`, `dotnet test Tum.Socs.sln --configuration Release --no-build` (and `Tum.Siem.Web` lint/tsc/build + `python scripts/validate-docs.py` when touched) after final edits. Unrun checks must be explicitly labeled `NOT RUN`.
4. **Independent PR Review (`CodeRabbit`):** Address verified security, functional correctness, and Clean Architecture review findings; skip invalid suggestions only with an explicit technical rationale.
5. **Production Promotion Requires Humans:** Only authorized maintainers promote `develop` -> `main` after passing `Build & Test (.NET 8.0 LTS)` and mandatory human approval.
