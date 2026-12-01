# EI-VS Rule 5 Benchmark Runbook

`tests/benchmarks/ei_vs_rule5_bench.py` produces the reproducible numbers EI-VS Rule 5 asks for. It uses only the Python standard library. Each run writes a Markdown report with a host disclosure and the SHA-256 and ISO-8601 time of every raw sample file. Raw files stay outside Git (`--raw-dir`, by default `~/tum-bench-raw/<UTC timestamp>/`). Commit the report to `docs/audits/` after review.

## What counts

- **Only durable acknowledgements.** `POST /api/logs/ingest` returns after the entry is sealed into the WORM ledger, which writes through and fsyncs before it acknowledges. Every ingest sample is therefore disk-flushed. The script never reports a fire-and-forget or RAM-only send rate. Failed requests are counted and excluded from the latency figures.
- **Percentiles with uncertainty.** p50, p90 and p99 come with a 95 % percentile-bootstrap confidence interval (2,000 seeded resamples, so the same raw file gives the same report).
- **Hardware disclosure.** OS, CPU, logical CPUs, memory and the flush policy are recorded automatically. The storage device and filesystem must be stated with `--storage`. A report with "undeclared" storage is not audit evidence.

## Modes

| Mode | Measures | Needs |
| :--- | :--- | :--- |
| `ingest` | Sealed-ingest latency and achieved EPS. It runs a baseline phase, then the same phase with `--hunters` concurrent `tum_hunter_ro` clients. **Pass:** WORM p99 degrades by less than `--max-degradation` (20 %) under hunter load. | A running appliance with ClickHouse, an admin login (`BENCH_SIEM_PASSWORD`), and the hunter account (`BENCH_HUNTER_PASSWORD`, created by `10-tum-roles.sh`). |
| `hunt` | ClickHouse hunt latency as the hunter user. The first run of each query is reported as cold, then `--repeat` warm runs, with p50/p90/p99 and 95 % CI. Server caches are not dropped (that needs an administrator), so "cold" is the first run in the session. | ClickHouse and `BENCH_HUNTER_PASSWORD`. |
| `detection` | Precision and recall over the golden corpus (the replay test fails on any false positive or missed attack), and mutation coverage per target from the adversarial harness. | The .NET SDK. |
| `selftest` | The statistics code (CI runs it). | Nothing. |

## Example

Windows (PowerShell or cmd, Python launcher):

```text
py -3 tests/benchmarks/ei_vs_rule5_bench.py ingest --siem http://localhost:5200 --clickhouse http://localhost:8123 --eps 200 --seconds 600 --hunters 2 --storage "NVMe SSD, NTFS" --report docs/audits/2026-12-02-ei-vs-rule5-ingest.md
```

Linux or macOS:

```text
python3 tests/benchmarks/ei_vs_rule5_bench.py ingest --siem http://localhost:5200 --clickhouse http://localhost:8123 --eps 200 --seconds 600 --hunters 2 --storage "NVMe SSD, ext4" --report docs/audits/2026-12-02-ei-vs-rule5-ingest.md
```

Replace the storage description and the date in the report name with your own.

The verdict is **INVALID** when a phase has no acknowledged request or no hunter query succeeded, and **FAIL** when more requests fail under hunter load than in the baseline. Failed requests are counted, never hidden in the latency figures.

## Not covered by the script

- OT telemetry: `ingest` posts one structured event to `/api/logs/ingest`. It does not send collector records through a decoder or syslog, so it measures nothing about `ot_telemetry_metrics`. Do not publish OT numbers from it.
- PCAP capture and replay of OT traffic (no collector exists yet). Keep captures off Git and list their SHA-256 in the report.
- Multi-node ClickHouse, and runs longer than the chosen `--seconds`. The 24 h disk-flushed soak (`tests/stress-test/run-disk-flushed-soak.ps1`) remains the long-duration gate.
