# TUM-OpenSIEM ClickHouse Soak — 2 h @ 500 EPS (UDP syslog)

- Audit ID: `TUM-SOAK-2026-11-29-01`
- Date: `2026-11-29` (08:26–10:28 UTC)
- Build: `tum-trust/tum-opensiem:2.0.0` built from `develop` (includes the ClickHouse healthcheck fix), root `docker-compose.yml` stack (appliance + `clickhouse/clickhouse-server`)
- Host: single Windows 11 workstation, Docker Desktop (WSL 2), 16 logical CPUs, 19.5 GiB available to Docker; other unrelated containers were running on the same host
- Load: `tests/stress-test/stress-test-50k-eps.mjs` with `TARGET_EPS=500`, 7200 s, UDP syslog to `127.0.0.1:514`
- Sampling: `tests/stress-test/soak-sampler.sh` (the run used an earlier revision without the `probe_ok` column), one sample per ~66 s (92 samples), raw data in [`2026-11-29-clickhouse-soak-samples.csv`](2026-11-29-clickhouse-soak-samples.csv)

## Summary

| Metric | Result |
| --- | --- |
| Events sent | 3,577,650 at an observed 497 EPS, 0 client errors (UDP handoff only) |
| Rows replicated to ClickHouse | 2,536,003 (348 rows/s average) |
| UDP messages dropped by the appliance | ~1.03 million, logged as `Dropped syslog UDP message (queue full)` |
| Appliance health | `healthy` in every sample; no restart |
| Appliance memory | 139 MiB at start, 523 → 607 → 625 → 642 MiB mean per quarter, 674 MiB max; 494 MiB idle after the load stopped |
| ClickHouse memory | 241–701 MiB, 591 MiB at the end |
| ClickHouse active parts | ≤ 14 (11 at the end): merges kept up |
| Storage | WORM ledger 2.25 GB, ClickHouse 0.67 GB on disk for the same rows (≈ 3.4× smaller) |
| Point query (`count()` by `client_ip`) | p50 639 ms, p95 10.4 s, max 15.9 s, measured end-to-end including `docker exec` (≈ 0.5 s floor) |

## Findings

1. **Sustained ingest ceiling ≈ 350 EPS on this host (Major).** Every received event is sealed into the WORM chain before it is queued for sinks, and `TamperProofLogChain.PersistEntryToFileAsync` opens the ledger file, writes with `WriteThrough` and calls `Flush(true)` for each entry under a single global lock. At 500 EPS the bounded UDP queue fills and about 29 % of messages are dropped. The drops are logged and counted, so no event is silently lost after it was accepted, but UDP senders get no back-pressure. Group commit (batching several entries per fsync while keeping "durable before acknowledged") is the fix; it changes the durability contract and is tracked as a separate task.
2. **Replication stays exact under load.** After the run the WORM ledger held 2,536,003 entries (`wc -l` over the ledger files) and ClickHouse held 2,536,003 rows with 2,536,003 distinct `log_id`s (`SELECT count(), uniqExact(log_id)`). An ID-level comparison run later on the same volume (after three further short load runs, 2,930,830 entries in total) found 0 ledger `log_id`s missing from ClickHouse and 0 ClickHouse `log_id`s missing from the ledger, with no duplicate IDs on either side. `tests/stress-test/soak-verify.sh` reproduces this check (ledger `log_id`s missing from ClickHouse, and the reverse).
3. **Memory growth flattens and is released.** Appliance memory rose quickly in the first 30 minutes (ingest buffers, recent-entry cache filling up to `RecentEntryCacheSize = 10 000`, JIT/tiered compilation) and then grew slowly (+18 MiB per 30 min in the last hour). After the load stopped it fell to 494 MiB. Two hours is not long enough to rule out a slow leak; the 24 h disk-flushed soak remains the gate for a zero-leak claim.
4. **Query latency spikes.** The median point query is fast, but p95 reached 10 s. The probe ran through `docker exec` on a host shared with other workloads, during heavy merges; this needs a dedicated re-measurement before it is used as a product number.

## Not covered

- 24 h duration, TCP/TLS syslog, agent ingestion, multi-node ClickHouse, and dedicated hardware.
- Server-side latency (receive → sealed → queryable); only client send latency was recorded (p99 1.9 ms).
- DuckDB projection (wired in the same change as this report, not enabled in this run).
