# AI Training & Data Hygiene Governance (`PLANNED` Fine-Tuning / `IMPLEMENTED` PII Hygiene)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [`EI-VS v2.0.0`](../../GEMINI.md)

---

## 1. Current State vs. Target Training Pipeline

- **Data Sanitization & Scrubbing (`IMPLEMENTED`):** When `EnableAutoPiiMasking` is `true` (default), [`TumPiiSanitizer`](../features/LOG_PARSING.md) redacts each regulated PII category whose per-category flag (for example `MaskEmailAddress`) is `true` from SIEM telemetry before storage or sink dispatch; when `EnableAutoPiiMasking` is `false`, telemetry is stored and exported without automated redaction. Offline [`LedgerPiiScrubber`](../features/DATA_RETENTION.md) removes legacy `RawSnippet` leaks from stored ledger files.
- **Automated Fine-Tuning / RL Feedback Loop (`PLANNED`):** There is **no** automated fine-tuning, weight update, or customer-log ingestion training job in this repository. Model updates for both runtime BYOM providers and coding assistants rely on external/managed model releases.

---

## 2. Mandatory Guardrails Before Future Training Work

Before introducing any model fine-tuning or retrieval (RAG) indexing workflow:
1. **Strict PII & Secret Gate:** Zero unmasked Thai National IDs, PANs, Bearer JWTs, or API secrets may enter training/evaluation datasets (`TumPiiSanitizer` verification + human dataset audit).
2. **Tenant Isolation Boundary (`PLANNED`):** Training or embedding corpora from one tenant must never leak into another tenant's retrieval index or model weights (requires multi-tenant `TenantId` isolation).
3. **Reproducible Benchmarks (`EI-VS Rule 5`):** Any claimed detection precision/recall or false-positive improvement must ship a reproducible eval script, fixed test dataset digest, and variance metrics.
