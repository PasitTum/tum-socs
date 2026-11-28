# AI Agent Approval Policy & DoA Matrix (`IMPLEMENTED`)

- **Authoritative Source:** [`GEMINI.md` Rule 7 & Rule 8](../../GEMINI.md) · [`.agents/policies/approval-matrix.md`](../../.agents/policies/approval-matrix.md) · [`AGENTS.md`](../../AGENTS.md)

---

## 1. Risk Classification & Approval Matrix

| Change Category | Risk Class | Agent May Prepare? | Human Pre-Approval Required? | Independent Specialist Review | Final Merge Authority |
| :--- | :---: | :---: | :---: | :---: | :--- |
| Documentation & RFC updates | `R0` | Yes | Only for scope/policy shifts | Docs / Reviewer | Maintainer (`Level 3`) |
| UI-only changes (no auth/data behavior) | `R1` | Yes | Yes | QA | Maintainer (`Level 3`) |
| API contracts, DB schemas (non-tenant-isolation), storage, perf | `R2` | Yes | Yes | QA + Architect | Maintainer (`Level 3`, or `Level 2` for WORM ledger) |
| Tenant-isolation boundaries & tenant-isolation DB schemas | `R3` | Yes | **Yes (Level 2 Mandatory)** | Security + Architect | **Level 2 Authority** |
| Authentication, OIDC, Authorization, RBAC | `R3` | Yes | **Yes (Level 2 Mandatory)** | Security Specialist | **Level 2 Authority** |
| Cryptography, signing keys, WORM chain/retention | `R3` | Yes | **Yes (Level 2 Mandatory)** | Security + Domain Specialist | **Level 2 Authority** |
| Sigma detection engine & rule semantics | `R3` | Yes | **Yes (Level 2 Mandatory)** | Detection Engineer | **Level 2 Authority** |
| CI permissions, secrets, deployment workflows | `R3` | Yes | **Yes (Level 2 Mandatory)** | Security / DevOps | **Level 2 Authority** |
| Amending `GEMINI.md` (`EI-VS v2.0.0`) | `Constitutional` | Proposal RFC/PR only | **Yes (Level 1 Mandatory)** | CTA / Chairman | **Level 1 (CTA / Chairman) Only** |

> **Precedence Rule:** Whenever a change spans multiple rows (for example, a database migration altering tenant isolation, WORM integrity, or authorization tables), the **stricter risk classification and higher DoA level take precedence** per [`AGENTS.md`](../../AGENTS.md).

---

## 2. Hard Prohibitions for Autonomous Agents

An AI coding agent operating in `TUMOhm/tum-socs` MUST NEVER:
1. Commit or push directly to `main` or `develop`.
2. Modify, weaken, or delete `GEMINI.md` (`EI-VS`) to unblock a failing check.
3. Skip failing tests, lower coverage/security thresholds, or mask errors with synthetic mock success.
4. Approve its own Pull Request or execute production deployments with live production credentials.
5. Claim a feature is `IMPLEMENTED` without verified source files and executed passing tests.
