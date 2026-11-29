# Data Retention, Replication & Query Pushdown (`IMPLEMENTED` / `PARTIAL` DuckDB & Live Soak)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [ADR-002](../architecture/ADRs/ADR-002-worm-and-columnar-projection.md)
- **Code References:** `TamperProofLogChain.cs`, `LedgerFileReader.cs`, `ColumnarLedgerReplicator.cs`, `ClickHouseSinkAdapter.cs`, `DuckDbSinkAdapter.cs`, `LedgerPiiScrubber.cs`

---

## 1. Storage Tiers & Retention Guarantees

| Tier | Format & Path | Durability & Bounds | Status |
| :--- | :--- | :--- | :--- |
| **Tier 1: WORM Ledger (Source of Truth)** | Daily `tumlog_YYYYMMDD.jsonl` in `Siem:StorageDirectory` | Synchronous disk append with `HashVersion = 2` SHA-256 chain & Merkle root. Configured retention policy `WormRetentionDays >= 90`. Recent RAM read limit `RecentEntryCacheSize = 10,000` (batch trimming with 25% slack retains up to `12,500` entries in memory between trims). | `IMPLEMENTED` |
| **Tier 2: ClickHouse Analytical Store** | `ReplacingMergeTree()` keyed on `(timestamp, log_id)` partitioned by `toYYYYMM(timestamp)` | Async file-tailing via `ColumnarLedgerReplicator`; per-destination checkpoint `clickhouse-{hash12}.checkpoint.json`; `LedgerFileReader` tracks SHA-256 first-line fingerprint to detect purges/recreation safely. | `IMPLEMENTED` *(multi-hour live disk soak: `PARTIAL`)* |
| **Tier 3: DuckDB Embedded Adapter** | Local DuckDB file via `DuckDB.NET.Data.Full` `1.5.6.1` | Compiles and unit-tests in `Tum.Log`; opt-in adapter only (not default Server storage). | `PARTIAL` |

---

## 2. Historical Query Pushdown (`ILogQueryStore`)

- When `Siem:Storage:ClickHouse:Endpoint` is configured, `LogsController` routes queries (`Lucene`-style AST parsed by `EventQueryParser` and translated by `ClickHouseQueryTranslator`) directly to ClickHouse via `ClickHouseSinkAdapter`.
- All count and page SQL statements append **`FINAL`** (`FROM db.table FINAL WHERE ...`) to deduplicate unmerged `ReplacingMergeTree` replay rows.
- Parses ClickHouse `simple`, `iso`, and `unix_timestamp` output formats fail-closed (`LogStoreUnavailableException` -> `HTTP 503`).
- When ClickHouse is not configured, `InMemoryRecentLogQueryStore` serves queries from the bounded recent ledger window (`RecentEntryCacheSize`).

---

## 3. Offline Raw-PII Scrubbing (`ledger scrub-raw-pii`)

Legacy ledgers created before `RawSnippet` removal can be migrated safely offline:

> [!IMPORTANT]
> **Stop `Tum.Siem.Server` before running this command.** `ledger scrub-raw-pii` executes in a separate process; concurrent appends between the file length check and atomic swap can be lost. Also protect or securely purge `--backup` after verification because the backup preserves pre-scrub raw PII files.

```bash
# Stop the running server/container first, e.g.: docker compose stop tum-siem-appliance
dotnet run --project Tum.Siem.Server -- ledger scrub-raw-pii --storage /path/to/tum_logs --backup /path/to/backup
```

- Verifies chain integrity **before** rewriting files and **after** rewriting files.
- Never removes `MaskedSnippet` / `RedactedSnippet` metadata; removes stale `.replication/*.checkpoint.json` files so ClickHouse replays cleanly; restores original files automatically if post-verification fails.
