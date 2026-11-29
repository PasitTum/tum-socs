# TUM-OpenSIEM Project Vision

- **Governance Baseline:** [RFC-DOCS-001](RFC-DOCS-001.md) · [EI-VS v2.0.0](../GEMINI.md)
- **Classification:** Strategic Vision & Architectural Direction (see [FEATURES.md](FEATURES.md) for current implementation status)

---

## 1. Core Problem: Eliminating the "Ingestion Tax"

Enterprise security telemetry continues to grow exponentially across cloud workloads, endpoints, identity providers, and AI agents. Traditional commercial SIEM platforms price by daily ingestion volume (`GB/day`) or events per second (`EPS`), forcing security teams into a dangerous trade-off:
- **Drop critical audit logs** to stay within budget, creating blind spots during incident response.
- **Accept prohibitive license growth** as regulatory retention requirements expand.

**TUM-OpenSIEM** is designed to decouple telemetry volume from licensing cost ("Zero Ingestion Tax") so organizations can retain complete evidentiary logs, correlate threats in real time, and deploy across on-premises, air-gapped, or hybrid cloud infrastructure.

---

## 2. Target Operator Personas

| Persona | Primary Objectives in TUM-OpenSIEM | Core Console & API Surfaces |
| :--- | :--- | :--- |
| **SOC Analyst / Incident Responder** | Monitor live threat radar, hunt MITRE ATT&CK techniques, inspect normalized forensic payloads, and drive incident cases to resolution. | Threat Radar, Log Explorer, Attack Graph, Threat Hunting, Incidents (`IncidentsController`, `ThreatHuntingController`). |
| **Compliance & Security Auditor** | Verify WORM hash-chain integrity, monitor PII redaction coverage, inspect ASVS audit trails, and export compliance bundles aligned with Thai CCA Sec 26 / PDPA / ISO 27001 patterns. | Compliance Frameworks, Audit Trail, Receipts, Export CLI (`ComplianceFrameworksController`, `AuditController`, `ReceiptsController`). |
| **Platform & SecOps Engineer** | Enroll endpoint agents, configure Syslog/HTTP/Cloud ingestion, tune Smart Sampling surges, deploy BYOM Local/Cloud LLMs, and maintain Docker/Helm infrastructure. | Agents, Decoders, Rules Sandbox, Deployment Generator, Settings (`AgentsController`, `DeploymentController`, `AiController`). |

---

## 3. Core Architectural Pillars

1. **Sovereign Data Integrity First:** Logs enter through PII redaction (`TumPiiSanitizer`) and seal into an append-only SHA-256 + Merkle chained WORM ledger (`TamperProofLogChain`) **before** downstream columnar projection or sampling.
2. **Columnar Scale Without Lock-In:** High-speed projection into ClickHouse (`ReplacingMergeTree`) for history queries, paired with opt-in DuckDB embedded analytics and Postgres/JSON control-plane durability.
3. **Hybrid Local + Cloud AI (BYOM):** Support both air-gapped local inference (Ollama) and commercial Cloud LLM APIs (OpenAI-compatible, Gemini, Anthropic) with strict PII sanitization, SSRF protections, and human-in-the-loop governance.
4. **Honest Engineering Governance:** Strict separation between verified `IMPLEMENTED` capabilities, `PARTIAL` opt-in modules, and `PLANNED` extensions — calibrated under [`EI-VS v2.0.0`](../GEMINI.md).
