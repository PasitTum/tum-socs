# Threat Model (`IMPLEMENTED` Core Mitigations)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [EI-VS v2.0.0](../../GEMINI.md)

---

## 1. Critical Assets (Tier 1)

| Asset | Sensitivity | Durability & Integrity Mechanism |
| :--- | :--- | :--- |
| **WORM Security Audit Ledger** (`tumlog_*.jsonl`) | High (Evidentiary / Legal) | Append-only SHA-256 v2 chaining + Binary Merkle Root (`TamperProofLogChain`). *Retention boundary:* local JSONL files remain regular writable files while the process is stopped (tail truncation or file deletion before startup resets the loaded head/count unless backed by OS append-only flags, immutable snapshots, or external WORM/S3 Object Lock + independent head checkpoints). |
| **Operator Credentials & Signing Keys** | Critical | PBKDF2-SHA256 (`120k` iter), JTI revocation table, RS256 OIDC keys, masked API responses. |
| **Endpoint Agent Credentials** | High | Stored exclusively as SHA-256 digests (`TokenHashHex`), verified in constant time. |
| **BYOM AI & Connector API Keys** | High | Persisted server-side in config stores (`ai_provider_config.json` / `cloud_connectors_config.json`); always returned masked to callers. |

---

## 2. Trust Boundaries & Mitigations

| Attack Surface / CWE | Threat Scenario | Implemented Mitigation | Status |
| :--- | :--- | :--- | :--- |
| **Log Tampering / Downgrade (`CWE-345`)** | Attacker alters legacy entries, downgrades `HashVersion`, or injects null detection items to forge hashes. | `TamperProofLogChain` HashVersion v2 length-prefixed canonicalization; fail-closed on unsupported `HashVersion` or `null` list entries; `WebAuditService` v2 canonicalization. | `IMPLEMENTED` |
| **Unencrypted ClickHouse Credentials (`CWE-319`)** | Sending Basic Auth credentials over plain `http://` across untrusted/external networks. | `ClickHouseStorageOptions` & `ClickHouseSinkAdapter` reject external non-private `http://` with credentials; non-loopback cluster `http://` requires explicit `AllowInsecureTransport=true`. | `IMPLEMENTED` |
| **SQL Injection in Columnar / PG Stores (`CWE-89`)** | Malicious search queries breaking out of ClickHouse or PostgreSQL SQL strings. | `Npgsql` parameterized queries; `ClickHouseQueryTranslator` binds all values as URL-encoded Escaped `param_*` parameters and validates identifiers via `^[A-Za-z_][A-Za-z0-9_]{0,127}$`. | `IMPLEMENTED` |
| **SSRF Metadata Theft (`CWE-918`)** | Attacker configures AI endpoint, alert webhook, or cloud connector pointing to `169.254.169.254`. | Metadata IP & hostname blocklists enforced before outbound HTTP calls (`AiThreatAnalyzerService`, `AlertChannelManagerService`, `CloudConnectorsService`). | `IMPLEMENTED` |
| **ReDoS & Memory Exhaustion (`CWE-1333` / `CWE-770`)** | Crafted huge syslog/log payloads stalling regex decoders or blowing RAM. | `32 KB` max raw log length (`LogDecoderPipeline.MaxRawLogLength`), bounded TCP/UDP channels, idle timeouts, `RecentEntryCacheSize` bounded window, regex timeouts (`100ms`). | `IMPLEMENTED` |
| **LLM Prompt Injection & PII Egress** | Attackers embed `<untrusted_telemetry_evidence>` closing tags or raw PII inside logs sent to AI analysis. | `AiThreatAnalyzerService` re-runs `ITumPiiSanitizer`, strips delimiter tags (`UntrustedDelimiterRegex`), and caps custom questions (`<= 500` chars). | `IMPLEMENTED` |
| **Plaintext Syslog Spoofing (`RFC 5426`/`6587`)** | Network attacker injects spoofed syslog events if port `5514` is exposed publicly. | Operator must restrict Syslog exposure to trusted internal segments / VPN / TLS proxy (`SyslogListenerOptions` warning). | `PARTIAL` *(TLS Syslog RFC 5425 is `PLANNED`)* |
