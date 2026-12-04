# Human Approval Matrix (Aligned with EI-VS v2.0.0 DoA)

Maps workflow Risk Classes (`R0`–`R3`) to Delegation of Authority (DoA) levels defined in `GEMINI.md` Section 1, Rule 7:
- **Level 1:** Chairman of the Board / Chief Technical Auditor (CTA) — Standard (`GEMINI.md`) & constitutional revisions.
- **Level 2:** VP of Engineering / Shared Security Guild Lead (or Designated Secondary Lead) — Mandatory for any change touching a Security Boundary, Cryptography, Identity Registry, WORM/Financial Ledger, or Architectural Invariant.
- **Level 3:** Designated Technical Lead / Solutions Architect — Operational non-security changes & local CI bypasses (with 14-day Break-Glass SLA if bypassed).

| Change | Risk Class | Agent may prepare | Human approval before implementation | Independent specialist review | Human merge approval (DoA Level) |
|---|---|---:|---:|---:|---:|
| Documentation-only | R0 | Yes | Usually not | No | Yes (Level 3) |
| UI-only, no auth/data behavior | R1 | Yes | Yes | QA | Yes (Level 3) |
| API contract / DB schema / storage / perf | R2 | Yes | Yes | QA + Architect | Yes (Level 3, or Level 2 if ledger) |
| Authn / Authz / RBAC / OIDC | R3 | Yes | Yes (Level 2) | Security specialist | Yes (**Level 2 Mandatory**) |
| Cryptography / key management | R3 | Yes | Yes (Level 2) | Security specialist | Yes (**Level 2 Mandatory**) |
| Ingestion / WORM Merkle / retention | R3 | Yes | Yes (Level 2) | Security + domain specialist | Yes (**Level 2 Mandatory**) |
| Detection engine / Sigma rules | R3 | Yes | Yes (Level 2) | Detection engineer | Yes (**Level 2 Mandatory**) |
| CI permissions / secrets / deployment | R3 | Yes | Yes (Level 2) | Security / DevOps | Yes (**Level 2 Mandatory**) |
| `GEMINI.md` / EI-VS amendments | — | RFC/PR only | Yes (**Level 1**) | CTA / Chairman | Yes (**Level 1 Mandatory**) |
| Production release / deployment | R3 | Prepare only | Yes | As applicable | Human executes |
| Tier B Commercial / Enterprise feature into public repo | R3 | `[COMMERCIAL GUARD]` check only | Yes (Product Owner) | Architect + Legal/PM | Yes (**Product Owner + Level 2**) |

Record approver, DoA level, date, task ID, design version, approved files/scope, risk class, visibility tier (`Tier A/B/C`), and conditions. Silence is not approval.
