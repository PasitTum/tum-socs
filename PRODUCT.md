# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **SOC Analyst / Incident Responder:** Monitors live ingestion, triages security alerts, inspects raw forensic payloads in Log Explorer, and investigates entity attack graphs during continuous shifts.
- **Executive / Compliance Auditor:** Reviews system integrity status, Thai Computer Crime Act B.E. 2560 Section 26 (CCA Sec 26) WORM retention posture, PDPA PII masking counts, and audit exports.
- **Platform / DevOps Engineer:** Authors and registers Sigma detection rules, tunes Smart Sampling Governor surge policies, monitors host node telemetry, and generates Docker/Helm/KEDA deployment bundles.

## Product Purpose

TUM-OpenSIEM (`Tum.Siem.Web`) is the operational console for a distributed .NET 8 SIEM & tamper-evident WORM audit ledger. Success means operators can verify real system health, trace live security events, manage Sigma rules, inspect compliance chain state, and generate deployment manifests without deceptive placeholder metrics or noisy UI chrome.

## Positioning

Combines deterministic PII sanitization (Thai Citizen ID Modulo-11 & Luhn PAN), Sigma YAML rule compilation, dynamic contextual risk scoring, and SHA-256 chained WORM `.jsonl` audit logging with fail-closed backend telemetry and bilingual (Thai/English) operator support.

## Operating Context

- Served statically from `Tum.Siem.Server/wwwroot/` on `:5200` (Docker/Helm) or Vite dev server (`:5173` proxied to `:5001`), plus Electron desktop wrapper (`Tum.Siem.Web/electron/main.cjs`).
- Six primary operational surfaces (`radar`, `explorer`, `graph`, `rules`, `compliance`, `deployment`), authenticated login (`LoginPage`), and secondary simulation/tooling flows (`AttackSimulatorModal`, `DatasetManagerModal`, `CyberRangeModal`, `ScanResultModal`).
- Bilingual Thai (`th`) and English (`en`) interface (`src/i18n/translations.ts`).

## Capabilities and Constraints

- **Preserve all 6 primary tabs, login, TH/EN i18n, Desktop/Mobile responsiveness, and exact backend API contracts (`src/api/siemApi.ts`).**
- **Relocate secondary workflows cleanly** (e.g., Attack Simulator, Dataset Manager, Cyber Range) out of the overcrowded top header into contextual workspaces or a dedicated tools menu/drawer while keeping all handlers and functionality intact.
- **Zero fabricated telemetry (EI-VS v2.0.0 & AGENTS.md):** Unavailable or null metrics must display honest `N/A` / `Unavailable` / `Degraded` states, never invented numbers, decorative status dots, or AI-slop card templates.

## Brand Commitments

- **Product Name:** TUM-SIEM / TUM-OpenSIEM (TUM Trust Security).
- **Language:** Bilingual Thai (`th`) and English (`en`) with tabular monospace numerals for logs, hashes, timestamps, and telemetry readings.

## Evidence on Hand

- Authentic backend REST APIs in `Tum.Siem.Server/Controllers/` (`Auth`, `Status`, `Dashboard`, `Logs`, `Sigma`, `Receipts`, `Deployment`, `Governor`, `Dataset`, `Infra`, `FileTracing`).
- 20 baseline Sigma YAML rules in `rules/`, SHA-256 WORM `.jsonl` chain storage, and optional local Cyber Range orchestrator (`:5040`).
- **Absent / Uncertified:** No live kernel eBPF attachment, no ISO 27001 certification, no Stratum 1 NTP client, no live AWS EC2/K8s scaling driver; UI must never fabricate these.

## Product Principles

1. **Operational Honesty:** Every indicator reflects verified backend state; missing or degraded signals are unmistakable.
2. **Information Density Over Chrome:** Logs, hashes, rules, and timelines lead the viewport; decorative borders, glowing dots, and repetitive 4-card rows stay out.
3. **Calm Precision Under Load:** Analysts spend hours in the tool; clear typographic hierarchy and restrained semantic color carry urgency only when a real threat or failure occurs.
4. **Role-Adaptable Clarity:** Primary triage (`radar`, `explorer`, `graph`), governance (`compliance`), and engineering (`rules`, `deployment`) share one coherent grammar without modal clutter.
