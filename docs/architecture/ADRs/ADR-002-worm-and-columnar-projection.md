# ADR-002: WORM Ledger Source-of-Truth & Async ClickHouse Projection (`IMPLEMENTED` / `PARTIAL`)

- **Status:** `IMPLEMENTED` core ledger & replicator; `PARTIAL` multi-hour ClickHouse soak validation
- **Governance:** [RFC-DOCS-001](../../RFC-DOCS-001.md) · [EI-VS v2.0.0 Rule 4](../../../GEMINI.md)

## Context

Statutory audit requirements (Thai CCA Sec 26 alignment pattern) forbid buffering audit logs exclusively in RAM or letting an external analytical store outage block or lose telemetry ingestion. Conversely, querying multi-month audit history directly from JSONL files does not scale for interactive SecOps filtering. Meanwhile, ClickHouse `ReplacingMergeTree` background merges are asynchronous, meaning crash-replayed batches can temporarily leave duplicate `(timestamp, log_id)` rows visible.

## Decision

1. **WORM Ledger First (`TamperProofLogChain`):** Every ingested event is sanitized for PII and synchronously sealed into append-only daily JSONL files with HashVersion `v2` SHA-256 chaining and binary Merkle root **before** downstream sampling or replication.
2. **Async File-Tailing Projection (`ColumnarLedgerReplicator`):** ClickHouse ingestion tails WORM files using byte offsets + first-line SHA-256 fingerprints (`LedgerFileReader`) and destination-keyed checkpoints (`clickhouse-{hash12}.checkpoint.json`), isolating ingestion availability from ClickHouse downtime.
3. **Deduplicated Parameterized Query Pushdown (`ILogQueryStore`):** When ClickHouse is configured, `ClickHouseSinkAdapter` executes bound `param_*` queries with `FINAL` on `ReplacingMergeTree` and parses `simple`, `iso`, and `unix_timestamp` formats fail-closed (`LogStoreUnavailableException` -> `HTTP 503`).

## Consequences

- **Positive:** Zero log loss if ClickHouse restarts; purge/rotation resets checkpoint cleanly; replayed batches never inflate query counts or produce duplicates; injection-proof parameterized queries.
- **Trade-off:** `FINAL` trades small read-time merge overhead for strong query deduplication; live multi-hour high-EPS ClickHouse soak telemetry remains to be certified under EI-VS Rule 5.
