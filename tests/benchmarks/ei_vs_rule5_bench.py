#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""EI-VS Rule 5 reproducible benchmark (stdlib only).

Modes:
  ingest     Sealed-ingest latency/EPS against a running SIEM (POST /api/logs/ingest returns after the WORM
             seal, so every sample is a durable, disk-flushed acknowledgement, never a RAM-only burst). Runs a
             baseline phase and a phase with concurrent tum_hunter_ro queries, and checks the WORM p99
             degradation under hunter load stays below --max-degradation (default 20 %).
  hunt       ClickHouse hunt latency as the hunter user: the first run of each query (cold) and --repeat
             warm runs, p50/p90/p99 with bootstrap 95 % confidence intervals.
  detection  Runs the golden-corpus replay and adversarial mutation tests and reports precision/recall
             (the replay test fails on any false positive or missed attack) and the mutation bypass rate.
  selftest   Checks the statistics code.

Raw samples are written to --raw-dir (keep it outside Git). The Markdown report written to --report lists the
host disclosure, every raw file with its SHA-256 and ISO-8601 time, and the results.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import random
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- statistics


def percentile(values: list[float], p: float) -> float:
    """Linear-interpolated percentile (the common "type 7" definition), p in [0, 100]."""
    if not values:
        raise ValueError("no samples")
    s = sorted(values)
    k = (len(s) - 1) * p / 100.0
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def bootstrap_ci(values: list[float], p: float, resamples: int = 2000, seed: int = 20261202) -> tuple[float, float]:
    """95 % percentile-bootstrap confidence interval of the p-th percentile (seeded, so reports reproduce)."""
    rng = random.Random(seed)
    n = len(values)
    estimates = sorted(percentile([values[rng.randrange(n)] for _ in range(n)], p) for _ in range(resamples))
    return estimates[int(0.025 * resamples)], estimates[int(0.975 * resamples) - 1]


def summarize(values: list[float]) -> dict:
    out = {"n": len(values)}
    for p in (50, 90, 99):
        lo, hi = bootstrap_ci(values, p)
        out[f"p{p}"] = percentile(values, p)
        out[f"p{p}_ci95"] = (lo, hi)
    return out


def selftest() -> None:
    assert percentile([1, 2, 3, 4], 50) == 2.5
    assert percentile([5], 99) == 5
    assert percentile(list(range(101)), 90) == 90
    data = [float(i) for i in range(1, 1001)]
    lo, hi = bootstrap_ci(data, 50)
    assert lo <= percentile(data, 50) <= hi and hi - lo < 100, (lo, hi)
    assert bootstrap_ci(data, 99) == bootstrap_ci(data, 99)          # seeded: reproducible
    s = summarize(data)
    assert s["p50"] <= s["p90"] <= s["p99"]
    assert degradation(10.0, 11.9) < 0.2 and degradation(10.0, 12.5) > 0.2
    print("selftest ok")


def degradation(baseline_p99: float, loaded_p99: float) -> float:
    return (loaded_p99 - baseline_p99) / baseline_p99

# ---------------------------------------------------------------- evidence


def disclosure(args: argparse.Namespace) -> dict:
    mem = None
    try:
        if hasattr(os, "sysconf"):
            mem = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError):
        pass
    return {
        "time_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "os": platform.platform(),
        "cpu": platform.processor() or platform.machine(),
        "logical_cpus": os.cpu_count(),
        "memory_bytes": mem if mem is not None else "not available on this OS (state it)",
        "storage": args.storage,
        "disk_flush": "WORM ledger: write-through + fsync per seal (acknowledged only after it); ClickHouse: server defaults",
        "python": sys.version.split()[0],
    }


def write_raw(raw_dir: pathlib.Path, name: str, rows: list[dict]) -> dict:
    raw_dir.mkdir(parents=True, exist_ok=True)
    path = raw_dir / name
    with path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return {"file": str(path), "sha256": digest, "written_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "rows": len(rows)}


def fmt(s: dict, unit: str = "ms") -> str:
    return " | ".join(f"p{p} {s[f'p{p}']:.1f} {unit} (95% CI {s[f'p{p}_ci95'][0]:.1f}–{s[f'p{p}_ci95'][1]:.1f})" for p in (50, 90, 99)) + f" | n={s['n']}"

# ---------------------------------------------------------------- ingest


def login(base: str, user: str, password: str) -> str:
    req = urllib.request.Request(base + "/api/auth/login", data=json.dumps({"username": user, "password": password}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)["token"]


def ingest_phase(base: str, token: str, seconds: int, eps: int, label: str) -> list[dict]:
    rows: list[dict] = []
    interval = 1.0 / eps
    end = time.monotonic() + seconds
    i = 0
    next_at = time.monotonic()
    while time.monotonic() < end:
        body = json.dumps({"eventName": "BENCH.EVENT", "clientIp": "10.99.0.1", "payloadSanitized": f"bench {label} {i}"}).encode()
        req = urllib.request.Request(base + "/api/logs/ingest", data=body, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
        t0 = time.perf_counter()
        ok = True
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                r.read()
        except (urllib.error.URLError, TimeoutError):
            ok = False
        rows.append({"phase": label, "i": i, "ms": (time.perf_counter() - t0) * 1000, "ok": ok, "t_utc": time.time()})
        i += 1
        next_at += interval
        time.sleep(max(0.0, next_at - time.monotonic()))
    return rows


def hunter_load(ch: str, user: str, password: str, database: str, stop: threading.Event, sink: list[dict]) -> None:
    queries = [
        f"SELECT count() FROM {database}.logs WHERE like(lowerUTF8(payload_sanitized), '%bench%')",
        f"SELECT client_ip, count() c FROM {database}.logs GROUP BY client_ip ORDER BY c DESC LIMIT 20",
    ]
    i = 0
    while not stop.is_set():
        t0 = time.perf_counter()
        code, _ = ch_query(ch, user, password, queries[i % len(queries)])
        sink.append({"q": i % len(queries), "ms": (time.perf_counter() - t0) * 1000, "http": code})
        i += 1


def ch_query(ch: str, user: str, password: str, sql: str) -> tuple[int, str]:
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = urllib.request.Request(ch.rstrip("/") + "/?readonly=1", data=sql.encode(), method="POST", headers={"Authorization": "Basic " + auth})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError) as e:
        return 0, str(e)


def run_ingest(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    token = login(args.siem, args.user, os.environ["BENCH_SIEM_PASSWORD"])
    base_rows = ingest_phase(args.siem, token, args.seconds, args.eps, "baseline")
    stop, hunts = threading.Event(), []
    workers = [threading.Thread(target=hunter_load, args=(args.clickhouse, args.hunter_user, os.environ["BENCH_HUNTER_PASSWORD"], args.database, stop, hunts))
               for _ in range(args.hunters)]
    for w in workers:
        w.start()
    loaded_rows = ingest_phase(args.siem, token, args.seconds, args.eps, "hunter-load")
    stop.set()
    for w in workers:
        w.join()

    raw = [write_raw(args.raw_dir, "ingest-baseline.jsonl", base_rows), write_raw(args.raw_dir, "ingest-hunter-load.jsonl", loaded_rows),
           write_raw(args.raw_dir, "hunter-queries.jsonl", hunts)]
    lines = ["## Sealed ingest (WORM, disk-flushed acknowledgement)", ""]
    results = {}
    for label, rows in (("baseline", base_rows), ("hunter-load", loaded_rows)):
        ok = [r["ms"] for r in rows if r["ok"]]
        failed = len(rows) - len(ok)
        span = rows[-1]["t_utc"] - rows[0]["t_utc"] if len(rows) > 1 else 1
        results[label] = summarize(ok)
        lines.append(f"- **{label}**: {fmt(results[label])} | achieved {len(ok) / span:.0f} acknowledged EPS (target {args.eps}) | {failed} failed")
    d = degradation(results["baseline"]["p99"], results["hunter-load"]["p99"])
    verdict = "PASS" if d < args.max_degradation else "FAIL"
    lines += ["", f"WORM p99 degradation under {args.hunters} concurrent hunter clients: {d * 100:.1f} % (limit {args.max_degradation * 100:.0f} %): **{verdict}**",
              f"Hunter queries run: {len(hunts)} ({sum(1 for h in hunts if h['http'] != 200)} refused or failed; refusals by the hunter limits are expected)", ""]
    return lines, raw

# ---------------------------------------------------------------- hunt latency


def run_hunt(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    password = os.environ["BENCH_HUNTER_PASSWORD"]
    queries = {
        "payload-substring": f"SELECT count() FROM {args.database}.logs FINAL WHERE like(lowerUTF8(payload_sanitized), '%union select%')",
        "auth-failures-by-user": f"SELECT user_id, count() FROM {args.database}.logs FINAL WHERE event_name = 'AUTH.FAILED' GROUP BY user_id ORDER BY 2 DESC LIMIT 50",
        "ip-24h": f"SELECT count() FROM {args.database}.logs FINAL WHERE client_ip = '10.99.0.1' AND timestamp > now() - INTERVAL 1 DAY",
    }
    rows, lines = [], ["## ClickHouse hunt latency (tum_hunter_ro)", ""]
    for name, sql in queries.items():
        samples = []
        for i in range(args.repeat + 1):
            t0 = time.perf_counter()
            code, _ = ch_query(args.clickhouse, args.hunter_user, password, sql)
            ms = (time.perf_counter() - t0) * 1000
            rows.append({"query": name, "run": i, "cold": i == 0, "ms": ms, "http": code})
            if i > 0 and code == 200:
                samples.append(ms)
        cold = rows[-(args.repeat + 1)]
        lines.append(f"- **{name}**: cold {cold['ms']:.1f} ms (HTTP {cold['http']}); warm {fmt(summarize(samples)) if samples else 'no successful runs'}")
    lines += ["", "Cold is the first run in this session; server caches are not dropped (that needs an administrator), so treat it as an upper bound of a warm server, not a cold start.", ""]
    return lines, [write_raw(args.raw_dir, "hunt-latency.jsonl", rows)]

# ---------------------------------------------------------------- detection quality


def run_detection(args: argparse.Namespace) -> tuple[list[str], list[dict]]:
    corpus = [json.loads(l) for l in pathlib.Path(args.repo, "tests/Tum.Log.Tests/Fixtures/golden-corpus.jsonl").read_text(encoding="utf-8").splitlines()
              if l.strip() and '"_comment"' not in l]
    attacks = sum(1 for c in corpus if c["kind"] == "attack")
    benign = len(corpus) - attacks
    proc = subprocess.run(["dotnet", "test", str(pathlib.Path(args.repo, "tests/Tum.Log.Tests")), "-p:LangVersion=12",
                           "--filter", "FullyQualifiedName~GoldenCorpusReplayTests|FullyQualifiedName~AdversarialEvasionHarnessTests",
                           "--logger", "console;verbosity=detailed"], capture_output=True, text=True, encoding="utf-8", errors="replace")
    passed = proc.returncode == 0
    bypass = re.findall(r"([\w-]+): (\d+)/(\d+) bypassed \(([\d.]+)% bypass", proc.stdout)
    lines = ["## Detection quality (golden corpus + adversarial mutations)", "",
             f"- Corpus: {attacks} attack and {benign} benign entries. Replay test {'passed' if passed else 'FAILED'}: "
             + (f"precision 1.00, recall 1.00 (TP {attacks}, FP 0, FN 0, TN {benign})" if passed else "see the raw test log")]
    for target, bypassed, cases, pct in bypass:
        lines.append(f"- Mutation coverage ({target}): {int(cases) - int(bypassed)}/{cases} mutated cases detected ({100 - float(pct):.1f} %), {bypassed} known bypasses tracked in the baseline")
    lines.append("")
    raw = [write_raw(args.raw_dir, "detection-test-log.jsonl", [{"line": l} for l in proc.stdout.splitlines()])]
    return lines, raw

# ---------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["ingest", "hunt", "detection", "selftest"])
    ap.add_argument("--siem", default="http://localhost:5200")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--clickhouse", default="http://localhost:8123")
    ap.add_argument("--hunter-user", default="tum_hunter_ro")
    ap.add_argument("--database", default="tum_siem")
    ap.add_argument("--eps", type=int, default=200)
    ap.add_argument("--seconds", type=int, default=300)
    ap.add_argument("--hunters", type=int, default=2)
    ap.add_argument("--repeat", type=int, default=30)
    ap.add_argument("--max-degradation", type=float, default=0.20)
    ap.add_argument("--storage", default="undeclared (state the disk model and filesystem)")
    ap.add_argument("--repo", default=str(pathlib.Path(__file__).resolve().parents[2]))
    ap.add_argument("--raw-dir", type=pathlib.Path, default=pathlib.Path.home() / "tum-bench-raw")
    ap.add_argument("--report", type=pathlib.Path)
    args = ap.parse_args()

    if args.mode == "selftest":
        selftest()
        return 0

    args.raw_dir = args.raw_dir / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    lines, raw = {"ingest": run_ingest, "hunt": run_hunt, "detection": run_detection}[args.mode](args)
    d = disclosure(args)
    report = [f"# EI-VS Rule 5 benchmark: {args.mode}", "", "## Host disclosure", ""]
    report += [f"- {k}: {v}" for k, v in d.items()]
    report += ["", *lines, "## Raw evidence (kept outside Git)", "", "| File | SHA-256 | Written (UTC) | Rows |", "| :--- | :--- | :--- | ---: |"]
    report += [f"| `{pathlib.Path(r['file']).name}` | `{r['sha256']}` | {r['written_utc']} | {r['rows']} |" for r in raw]
    text = "\n".join(report) + "\n"
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
