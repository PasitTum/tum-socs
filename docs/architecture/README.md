# 02 — Architecture & Design (`TUM-SOCS`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [EI-VS v2.0.0](../../GEMINI.md)

This section documents the verified runtime and structural design of **TUM-OpenSIEM** on `develop`.

---

## Documents in This Category

| Document | Status | Description |
| :--- | :--- | :--- |
| [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md) | `IMPLEMENTED` | 4-layer Clean Architecture (`Domain`, `Application`, `Infrastructure`, `Server`), `Tum.Log` SDK, `Tum.Siem.Agent`, `Tum.Siem.Web`, and boundary tests. |
| [DATA_FLOW.md](DATA_FLOW.md) | `IMPLEMENTED` / `PARTIAL` | Event lifecycle from ingestion/Syslog through PII masking, Sigma, WORM JSONL chaining, `ColumnarLedgerReplicator`, and ClickHouse query pushdown. |
| [TECH_STACK.md](TECH_STACK.md) | `IMPLEMENTED` | Verified .NET 8, NuGet, React/Vite, Docker, Helm, and CI/CD technology stack. |
| [ADR-001](ADRs/ADR-001-clean-architecture.md) | `IMPLEMENTED` | Decision record for splitting `Tum.Siem.Server` into 4 strict Clean Architecture projects. |
| [ADR-002](ADRs/ADR-002-worm-and-columnar-projection.md) | `IMPLEMENTED` / `PARTIAL` | Decision record separating the durable WORM JSONL source-of-truth ledger from ClickHouse projection & `FINAL` queries. |
| [ADR-003](ADRs/ADR-003-fail-closed-security-and-byom-ai.md) | `IMPLEMENTED` / `PARTIAL` | Decision record for fail-closed security boundaries and hybrid Cloud/Local BYOM AI execution. |
