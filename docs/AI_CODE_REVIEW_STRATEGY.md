# TUM-SOCS – AI Code Review Strategy & Configuration

**Project:** TUM-SOCS / TUM-OpenSIEM  
**Repository:** https://github.com/TUMOhm/tum-socs  
**Status:** Active  
**Review Architecture:** Multi-AI Code Review  
**Approval Model:** Human Approval Required

---

## 1. Objective

Establish a consistent multi-reviewer AI Code Review workflow for **TUM-SOCS** to raise software quality, security posture, and architectural integrity without vendor lock-in.

Primary objectives:
- Improve code quality and maintainability across `.NET 8` and `React/TypeScript` layers.
- Detect logic defects, concurrency hazards, and security vulnerabilities early in Pull Requests.
- Enforce 4-layer Clean Architecture boundaries automatically before human review.
- Preserve strict human accountability over approvals, merges, and security changes.

## 2. Repository Baseline

**Target Repository:** `TUMOhm/tum-socs` (transferred from `PasitTum/tum-socs`)

| Item | Current State |
| :--- | :--- |
| Repository Visibility | Public |
| Default Branch | `main` |
| Integration Branch | `develop` |
| Architecture | .NET Solution (`Tum.Siem.*`, `Tum.Log`, `Tum.Siem.Agent`) + `Tum.Siem.Web` |
| Framework | `.NET 8.0 LTS` |
| Main Solution | `Tum.Socs.sln` |
| CI/CD | GitHub Actions (`.github/workflows/ci.yml`, `.github/workflows/security.yml`) |
| Contributor Guide | `CONTRIBUTING.md` |
| Branch Strategy | `GIT_FLOW.md` |
| Security Policy | `SECURITY.md` |
| CodeRabbit Config | [`.coderabbit.yaml`](../.coderabbit.yaml) |

### 2.1 Existing CI Pipeline

GitHub Actions executes on `pull_request` and `push`:
1. Restore and check vulnerable NuGet dependencies (`dotnet list package --vulnerable --include-transitive`).
2. Build `Tum.Socs.sln` in `Release` configuration and run automated tests (`tests/Tum.Log.Tests`).
3. Publish `Tum.Siem.Server` artifacts.
4. Validate `Tum.Siem.Web` (`npm audit --audit-level=high`, `npm run lint`, `npx tsc -b --noEmit`, `npm run build`).
5. Validate Helm charts, Bash/PowerShell/JS syntax, and governed Markdown/YAML (`scripts/validate-docs.py`).
6. Run CodeQL SAST and Trivy filesystem/container/config scans.

### 2.2 Git Flow

| Branch | Purpose |
| :--- | :--- |
| `main` | Production releases (protected; requires CI + human approval) |
| `develop` | Active integration branch (PR-only) |
| `feature/*` | Feature development (branched off `develop`) |
| `bugfix/*` | Bug fixes (branched off `develop`) |
| `release/*` | Release stabilization (branched off `develop`) |
| `hotfix/*` | Urgent production fixes (branched off `main`) |

## 3. Multi-AI Reviewer Architecture

Two automated review tools inspect Pull Requests with clear separation of concerns:

### 3.1 CodeRabbit
**Role:** Primary Reviewer  
**Responsibilities:** Logic bug detection, CWE security analysis, Clean Architecture boundary validation, API contract consistency, concurrency/error-handling review, performance checks, and PR summaries.

### 3.2 Sourcery
**Role:** Secondary Reviewer  
**Responsibilities:** Code quality, refactoring opportunities, readability, duplication reduction, and maintainability hints.

### 3.3 Responsibility Matrix

| Review Area | CodeRabbit | Sourcery |
| :--- | :--- | :--- |
| Logic Bugs | Primary | Secondary |
| Security | Primary | Supporting |
| Architecture | Primary | Supporting |
| Refactoring | Supporting | Primary |
| Maintainability | Supporting | Primary |
| Code Readability | Supporting | Primary |
| Performance | Primary | Primary |
| PR Summary | Primary | Optional |

## 4. Review Flow Architecture

```text
                 GitHub Repository
                         |
                         v
                  Pull Request
                         |
              +----------+----------+
              |                     |
              v                     v
         CodeRabbit              Sourcery
         (Primary)              (Secondary)
              |                     |
              v                     v
         Code Findings         Quality Findings
              |                     |
              +----------+----------+
                         |
                         v
                  GitHub Actions
                         |
                         v
                   Quality Gates
                         |
             +-----------+-----------+
             |           |           |
             v           v           v
           Build       Tests        SAST
             |           |           |
             +-----------+-----------+
                         |
                         v
                  Human Approval
                         |
                         v
                       Merge
```

## 5. CodeRabbit Configuration (`.coderabbit.yaml`)

See the live repository configuration at [`.coderabbit.yaml`](../.coderabbit.yaml), which instructs CodeRabbit to enforce:
- Clean Architecture layer boundaries (`Server -> Infrastructure -> Application -> Domain`, no `.cs` files under legacy `Tum.Siem.Server/{Services,Persistence,Models,Authorization,Configuration}`).
- C# async/concurrency safety, resource lifecycle, `.NET 8` / `C# 12` & Native AOT compatibility.
- Sigma YAML detection rule checks (`**/rules/**/*.yml`), GitHub Actions security, Dockerfile non-root checks, and `SECURITY.md` consistency.

## 6. Sourcery Configuration

Sourcery GitHub Integration is configured as an optional secondary reviewer on `TUMOhm/tum-socs`. Note that [`.sourcery.yaml`](../.sourcery.yaml) sets `request_review: author`, while automated PR creation is disabled through the Sourcery Dashboard (not via `.sourcery.yaml`).

Recommended dashboard settings:

| Setting | Recommendation |
| :--- | :--- |
| AI Review | Enabled |
| Pull Request Review | Enabled |
| Review Comments | Enabled |
| Refactoring Suggestions | Enabled |
| Auto Commit | Disabled |
| Auto Merge | Disabled |

## 7. Security and Governance Policy

### 7.1 Human Approval
AI systems must never independently approve or merge production code:
1. Automated review runs on PR open/update.
2. Authors inspect every finding against actual source code.
3. Authors resolve valid findings and verify locally.
4. CI quality and security gates execute.
5. Human maintainer approves and merges.

### 7.2 Data Protection
Never expose API keys, passwords, private certificates, customer logs, production credentials, or confidential data in prompts, reviews, or documentation.

## 8. Branch Protection Baseline

| Rule | Setting |
| :--- | :--- |
| Require Pull Request | Enabled (`main`, `develop`) |
| Require Status Checks | Enabled (`Build & Test (.NET 8.0 LTS)`) |
| Require Human Approval | Enabled on `main` |
| Require Conversation Resolution | Enabled |
| Block Force Push | Enabled (`main`, `develop`) |
| Autonomous AI Merge | Disabled |
