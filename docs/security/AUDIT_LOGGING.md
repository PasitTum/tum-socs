# Audit Logging & Evidence Integrity (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [EI-VS v2.0.0 Rule 4](../../GEMINI.md)
- **Code Evidence:** [`TamperProofLogChain.cs`](../../Tum.Log/Infrastructure/TamperProofLogChain.cs), [`LedgerPiiScrubber.cs`](../../Tum.Log/Infrastructure/LedgerPiiScrubber.cs), [`WebAuditService.cs`](../../Tum.Siem.Infrastructure/Audit/WebAuditService.cs), [`WebAuditMiddleware.cs`](../../Tum.Siem.Server/Middleware/WebAuditMiddleware.cs)

---

## 1. WORM Telemetry Ledger (`TamperProofLogChain`)

Every security telemetry log passes through `TumPiiSanitizer` and is appended synchronously to daily JSONL files (`tumlog_YYYYMMDD.jsonl`):

- **Hash Versioning (`HashVersion` v1 & v2):**
  - `v1` retained read-only for backward verification of existing ledgers *(note: `v1` does not hash detection arrays, so null-element detection array checks apply strictly to `v2`)*.
  - `v2` (`CurrentHashVersion = 2`) seals all evidentiary fields including normalized timestamps, sanitized payloads, `RedactedDetails` (`MaskedSnippet`), `SecurityThreats`, and `OutboundLeaks` (`RedactedSnippet`) — deliberately excluding `RawSnippet` and mutable post-seal sink delivery status (`DispatchedSinks` / `FailedSinks`).
  - Unsupported `HashVersion` values fail verification closed (`VerifyChainIntegrityAsync()` returns `false`), and `v2` entries additionally reject `null` elements inside detection collections.
- **Merkle Chain, Export Sizing & WORM Retention Boundaries:**
  - Each append links `PreviousEntryHash` and updates the rolling SHA-256 `MerkleRoot`.
  - Runtime recent-window RAM is bounded by `RecentEntryCacheSize` (`10,000` default) and `VerifyChainIntegrityAsync` streams disk files one line at a time; however, `ExportComplianceAuditLogAsync` collects all matching entries and hashes in `[fromUtc, toUtc]` in memory before serializing, so operators should bound export date windows for large ledgers.
  - Because `tumlog_*.jsonl` files reside on regular local filesystems, deleting whole files or trailing lines *while the server is stopped* causes `LoadPersistedLedgerFromDisk()` on restart to rebuild head/count from remaining entries. Enforcing true WORM immutability requires OS/storage controls (`chattr +a`, read-only snapshots, external WORM storage, or independent off-host head checkpoints).
- **Offline Raw-PII Migration (`ledger scrub-raw-pii`):** Safely strips legacy unmasked `RawSnippet` JSON properties across old ledger files with mandatory pre- and post-verification, atomic temp writes, full backup restore on error, and replication checkpoint reset.

---

## 2. Web Activity Audit Trail (`WebAuditMiddleware` + `WebAuditService`)

Inspired by OWASP ASVS V7 / Audit.NET:
- Captures actor username, role, HTTP method/path, sanitized query string (automatically redacting `token`, `code`, `code_verifier`, `client_secret`, `password`, `api_key`, etc.), status code, duration, and forensic delta metadata.
- Stores an independent SHA-256 hash-chained log (`web_audit_logs.jsonl`) using length-prefixed `v2` canonicalization (`CWE-345` resistant).
- **Best-Effort WORM Mirroring:** Mirrors critical administrative mutations (user/group/RBAC changes, settings, OIDC, AI config, Sigma rule mutations) and authorization denials (`HTTP 403`) into the main WORM ledger when `ITamperProofLogStorage` is wired; if WORM append fails, `WebAuditService` logs a warning while retaining the local web audit entry.
- **Query & Export Limits:** In-app queries and `CSV`/`JSON` exports (`audit:read`, `audit:export`) operate over the latest `20,000` in-memory cached records (`MaxInMemoryCache = 20_000`) and cap exports at `10,000` rows; full historical forensics beyond that window must inspect `web_audit_logs.jsonl` on disk directly.

---

## 3. Compliance Boundary Statement

Cryptographic tamper-evidence and PII redaction are **`IMPLEMENTED`** in software. However, **official external legal audits or certifications** (Thai Computer Crime Act B.E. 2560 Sec 26, PDPA B.E. 2562, ISO/IEC 27001) remain **`PLANNED`** until formal third-party assessment and Stratum-1 NTP clock synchronization are completed.
