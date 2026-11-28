# TUM-SOCS – AI Code Review Strategy & Configuration

**Project:** TUM-SOCS / TUM-OpenSIEM  
**Repository:** https://github.com/PasitTum/tum-socs  
**Status:** Active  
**Review Architecture:** Multi-AI Code Review  
**Approval Model:** Human Approval Required

---

## 1. Objective

กำหนดมาตรฐานการใช้ AI Code Review สำหรับ TUM-SOCS โดยใช้ AI Reviewer มากกว่าหนึ่งระบบ เพื่อเพิ่มคุณภาพซอฟต์แวร์ ความปลอดภัย และความน่าเชื่อถือของระบบ โดยไม่สร้าง Vendor Lock-in

เป้าหมายหลัก:

- เพิ่ม Code Quality และ Maintainability
- ตรวจจับ Logic Bugs และ Security Vulnerabilities
- ตรวจสอบ Architectural Consistency
- ลดความเสี่ยงจากการเปลี่ยนแปลงโค้ด
- สนับสนุน Open Source Community
- เตรียมข้อมูลสำหรับพัฒนา TUM-SOCS AI Reviewer ในอนาคต

## 2. Repository Assessment

Repository ที่ใช้เป็นฐานในการออกแบบ:

`PasitTum/tum-socs`

| Item | Current State |
|---|---|
| Repository Visibility | Public |
| Default Branch | main |
| Integration Branch | develop |
| Architecture | .NET Solution |
| Framework | .NET 8 |
| Main Solution | Tum.Socs.sln |
| CI/CD | GitHub Actions |
| CI Workflow | .github/workflows/ci.yml |
| Contributor Guide | CONTRIBUTING.md |
| Branch Strategy | GIT_FLOW.md |
| Security Policy | SECURITY.md |
| CodeRabbit Config | `.coderabbit.yaml` (Configured) |

### 2.1 Existing CI Pipeline

GitHub Actions ทำงานดังนี้:

1. Checkout Repository
2. Setup .NET SDK 8.0 & Node.js 22
3. Restore Dependencies
4. Build Solution (Release Mode)
5. Execute Unit & Regression Tests
6. Publish OpenSIEM Server Artifacts
7. Validate Web Console (Lint, Typecheck, Build)
8. Validate Helm Charts, Bash & PowerShell Scripts Syntax
9. Dependency Security Audit & Vulnerability Check

### 2.2 Git Flow

โครงการใช้ Git Flow โดยมี Branch สำคัญดังนี้:

| Branch | Purpose |
|---|---|
| main | Production |
| develop | Integration |
| feature/* | Feature Development |
| bugfix/* | Bug Fixes |
| release/* | Release Stabilization |
| hotfix/* | Production Hotfix |

AI Review รองรับ PR ที่ Target ไปยังทั้ง `main`, `develop` และ Branch ย่อยตาม stacked PR sequence (`cr/*`, `feature/*`)

## 3. Multi-AI Reviewer Architecture

ใช้ AI Reviewer สองระบบ โดยแบ่งหน้าที่ไม่ให้ซ้ำซ้อนกัน:

### 3.1 CodeRabbit

**Role:** Primary Reviewer

**Responsibilities:**
- Logic Bug Detection
- Security Vulnerability Review
- Architectural Consistency
- API Contract Validation
- Error Handling
- Concurrency Issues
- Performance Issues
- Pull Request Summary

### 3.2 Sourcery

**Role:** Secondary Reviewer

**Responsibilities:**
- Code Quality
- Refactoring Suggestions
- Maintainability
- Readability
- Code Duplication
- Performance Optimization Suggestions
- Coding Best Practices

### 3.3 Responsibility Matrix

| Review Area | CodeRabbit | Sourcery |
|---|---|---|
| Logic Bugs | Primary | Secondary |
| Security | Primary | Supporting |
| Architecture | Primary | Supporting |
| Refactoring | Supporting | Primary |
| Maintainability | Supporting | Primary |
| Code Readability | Supporting | Primary |
| Performance | Primary | Primary |
| PR Summary | Primary | Optional |

## 4. Proposed Architecture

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
         Primary                 Secondary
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

```yaml
# yaml-language-server: $schema=https://coderabbit.ai/integrations/schema.v2.json

language: en-US

reviews:
  profile: chill
  request_changes_workflow: false
  high_level_summary: true
  review_status: true

  auto_review:
    enabled: true
    auto_incremental_review: true
    drafts: false
    base_branches:
      - ".*"

  path_filters:
    - "!**/node_modules/**"
    - "!**/dist/**"
    - "!**/build/**"
    - "!**/coverage/**"
    - "!**/.venv/**"
    - "!**/vendor/**"

  path_instructions:
    - path: "**/*.cs"
      instructions: |
        Review C# code for correctness, security,
        reliability, performance and maintainability.

        Pay particular attention to:
        - Async/await and concurrency safety
        - Resource and memory management
        - Null handling and exception handling
        - Dependency injection and lifecycle management
        - API contract consistency
        - .NET 8 compatibility
        - Native AOT compatibility where applicable

        Report actionable defects rather than speculative
        refactoring suggestions.

    - path: "**/rules/**/*.yml"
      instructions: |
        Review Sigma detection rules for correctness,
        detection coverage and false-positive risks.

        Validate:
        - Detection logic
        - Selection and filter conditions
        - Log source definitions
        - MITRE ATT&CK tags
        - False-positive documentation
        - YAML syntax and consistency

    - path: "**/*.csproj"
      instructions: |
        Review project configuration, dependency versions,
        build settings, security settings and Native AOT
        compatibility where applicable.

    - path: ".github/workflows/**"
      instructions: |
        Review GitHub Actions workflows for:
        - Least-privilege permissions
        - Untrusted input handling
        - Third-party action pinning
        - Secret exposure
        - Supply-chain security
        - Workflow trigger safety

    - path: "**/Dockerfile*"
      instructions: |
        Review container security, non-root execution,
        image provenance, dependency management and
        unnecessary privileges.

    - path: "**/SECURITY.md"
      instructions: |
        Check that security reporting procedures and
        supported-version policies are clear and consistent.
```

## 6. Sourcery Configuration

ติดตั้ง Sourcery GitHub Integration และเปิดใช้งานสำหรับ Repository `PasitTum/tum-socs`

การตั้งค่าที่แนะนำ:

| Setting | Recommendation |
|---|---|
| AI Review | Enabled |
| Pull Request Review | Enabled |
| Review Comments | Enabled |
| Refactoring Suggestions | Enabled |
| Auto Commit | Disabled |
| Auto Merge | Disabled |

## 7. Security and Governance Policy

### 7.1 Human Approval
AI systems must not independently approve or merge production code.
1. AI performs review.
2. Developer examines findings.
3. Developer fixes valid findings.
4. CI pipeline executes.
5. Human reviewer approves.
6. Authorized maintainer merges.

### 7.2 Autofix Policy
- Autofix may generate proposed changes.
- No unrestricted automatic commits.
- All changes must be reviewed.
- CI must pass before merging.
- Security-sensitive changes require additional human inspection.

### 7.3 Data Protection
Never expose API Keys, Passwords, Private Certificates, Customer Logs, Production Credentials, or Confidential Enterprise Data.

### 7.4 AI Governance
- Least Privilege
- Data Minimization
- Auditability
- Human Oversight
- Vendor Risk Assessment
- License Compliance

## 8. GitHub Branch Protection

| Rule | Setting |
|---|---|
| Require Pull Request | Enabled |
| Require Human Approval | Enabled |
| Require Status Checks | Enabled |
| Require Conversation Resolution | Enabled |
| Block Force Push | Enabled (on default branch) |
| AI Auto Merge | Disabled |

## 9. Implementation Roadmap

- **Phase 1 – Direct Integration:** Install CodeRabbit & Sourcery, configure `.coderabbit.yaml`, validate PR review workflows.
- **Phase 2 – Quality Gates:** Enhance GitHub Actions with vulnerability scanning, formatting, and SAST.
- **Phase 3 – Review Optimization:** Analyze overlapping findings, tune prompt rules and severity classifications.
- **Phase 4 – TUM-SOCS AI Review Aggregator:** Build internal orchestrator to consolidate multi-model review telemetry.
- **Phase 5 – Native AI Reviewer:** Integrate TUM-SOCS proprietary security reasoning models.
