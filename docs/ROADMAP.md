# TUM-OpenSIEM Product & Licensing Roadmap

- **Governance Baseline:** [RFC-DOCS-001](RFC-DOCS-001.md) · [EI-VS v2.0.0](../GEMINI.md)
- **Note:** Roadmap phases represent business & product targets (`PLANNED` unless cross-referenced as `IMPLEMENTED`/`PARTIAL` in [FEATURES.md](FEATURES.md)).

---

## 1. Strategic Product Phases (Phased Open-Core Rollout)

| Phase | Target Objective | Current Status | Key Deliverables & Technical Gates |
| :--- | :--- | :--- | :--- |
| **Phase 1** | **TUM-OpenSIEM Core Production-Ready** | `IN_PROGRESS` | Clean Architecture 4-layer split (`IMPLEMENTED`), ClickHouse write + `FINAL` query pushdown (`IMPLEMENTED`), Syslog UDP/TCP (`IMPLEMENTED`), multi-hour disk-flushed soak & E2E verification (`PARTIAL`), Security hardening & CI gates (`IMPLEMENTED`). |
| **Phase 2** | **Community Edition & Ecosystem Launch** | `PLANNED` | Public SDK/Connector & Sigma Rules ecosystem, documented contributor onboarding (`CONTRIBUTING.md`), Boundary Separation / CLA model before accepting external Core PRs. |
| **Phase 3** | **Enterprise Edition & Thailand Compliance Pack** | `PLANNED` | Multi-tenant `TenantId` isolation across storage & RBAC (`PLANNED`), HA clustering, dedicated Thai CCA Sec 26 / PDPA external legal audit & prebuilt audit report packages. |
| **Phase 4** | **SOAR Engine & Playbook Automation** | `PLANNED` | Automated containment workflows, human-approved response actions, firewall/IAM quarantine connectors, and approval SLAs. |
| **Phase 5** | **Full Case Management & Unified SOC Console** | `PARTIAL` | Base incident CRUD & triage notes exist (`IMPLEMENTED`); SLA timers, evidence lockers, cross-tenant escalation, and executive dashboards remain `PLANNED`. |
| **Phase 6** | **Managed SIEM / MDR Offering** | `PLANNED` | Multi-tenant SaaS control plane, remote fleet management, customer billing isolation, and 24/7 MSSP tenancy views. |
| **Phase 7** | **Regional Compliance Packs (ASEAN & Global)** | `PLANNED` | Dedicated Singapore (MAS TRM / PDPA), EU (GDPR / NIS2), and US compliance mapping packs as commercial add-ons. |

---

## 2. Target Licensing Architecture (Commercial-First Open Core)

> **Current Repository License Disclosure (`IMPLEMENTED` Reality):**  
> This repository is currently distributed under **[Apache License 2.0](../LICENSE)**, and existing C# source files contain Apache 2.0 headers. Per `RFC-DOCS-001` Section 5, previously published commits remain perpetually Apache 2.0. The **BSL 1.1 / Commercial** tiers below represent the **target licensing model (`PLANNED`)** for future Core/Enterprise releases once Legal Entity naming, Additional Use Grants, and contributor/boundary agreements are formally ratified.

### Planned Multi-Tier License Structure

| Product Layer | Target License | Scope | Rationale |
| :--- | :--- | :--- | :--- |
| **TUM Core** | **BSL 1.1** *(Planned)* | Core SIEM Ingestion Pipeline, Detection Engine, Dynamic Risk Scoring, Core Analytics | Source-available for inspection and internal/non-competing usage; restricts competing SaaS/SIEM redistribution until Change Date (e.g., 4 years -> Apache 2.0). |
| **TUM Developer Ecosystem** | **Apache 2.0** *(Current & Retained)* | `Tum.Log` SDK, API clients, decoder/connector interfaces, Sigma Rules (`rules/`), documentation tools | Frictionless community contribution without requiring Core commercial CLA complexity (Boundary Separation). |
| **TUM Enterprise** | **Proprietary Commercial** *(Planned)* | Multi-tenancy (`TenantId`), Enterprise RBAC Federation policies, High-Availability clustering, Executive Compliance Reporting | Monetizable enterprise governance features. |
| **TUM SOAR** | **Commercial** *(Planned)* | Playbook engine, workflow orchestration, automated active response, approval workflows | High-value SecOps automation. |
| **TUM Regional Compliance Packs** | **Commercial Add-on** *(Planned)* | Jurisdiction-specific rule & evidence packs (Thailand CCA/PDPA, EU, Singapore, US) | Localized regulatory audit tooling. |

### Reference Target BSL 1.1 Terms (Draft Concept Only — Requires Legal Review)

```text
Business Source License 1.1 (Draft Reference — Not Active Legal Text)
Licensor: [Designated TUM Legal Entity]
Licensed Work: TUM-OpenSIEM Core
Additional Use Grant:
  Permitted: Personal/educational use, internal organizational SecOps use, non-commercial research, development & testing.
  Restricted: Offering a competing commercial SIEM product or competing managed SIEM SaaS without commercial license.
Change Date: [Release Date + 4 years]
Change License: Apache License 2.0
```
