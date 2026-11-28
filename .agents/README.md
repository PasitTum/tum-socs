# TUM AI Development Workflow

The `.agents/` directory contains the human-readable AI workflow contract aligned with:
- `GEMINI.md` — TUM Group EI-VS v2.0.0 (`TUM-STD-ENG-001`)
- `AGENTS.md` — CTA / RTA-03 Operating Mandate & AI Engineering Contract
- `GIT_FLOW.md` — Git Flow Branching Strategy (`main`, `develop`, `feature/*`, `bugfix/*`, `release/*`, `hotfix/*`)
- `docs/AI_CODE_REVIEW_STRATEGY.md` — Multi-AI PR Review (`.coderabbit.yaml`, `.sourcery.yaml`)

Existing skills under `.agents/skills/` (such as `design-lab`) remain intact.

## v1 model
- **Multi-model:** provider/model choice is replaceable; PR review uses CodeRabbit (primary) and Sourcery (secondary) alongside independent agent/human review.
- **Semi-autonomous:** agents prepare and verify changes; humans approve sensitive design, merge, release, and deployment according to EI-VS DoA Levels 1–3.
- **Evidence-first:** repository claims come from source at a verified SHA; execution claims come from actual tool/CI output.
- **Audit-first:** establish a verified baseline before remediation or feature work.

## Roles
Orchestrator, Analyst/Architect, Developer, QA, Security Reviewer, Documentation Agent.

## Enforcement boundary
Markdown instructions do not enforce permissions. Actual enforcement relies on GitHub rulesets/branch protection on `main` and `develop`, required CI checks (`.github/workflows/ci.yml`), least-privilege tokens, isolated runners, secret/SAST/container scanning, and human review.
