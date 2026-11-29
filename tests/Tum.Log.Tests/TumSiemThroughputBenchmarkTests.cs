// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Ingestion;
using Xunit;
using Xunit.Abstractions;

namespace Tum.Trust.Security.Tests
{
    /// <summary>
    /// [SYNTHETIC_BENCHMARK] In-memory RingBuffer channel micro-benchmark.
    /// Measures RAM-only enqueue/drain throughput without persistent disk write-flush or external sinks.
    /// </summary>
    public class TumSiemThroughputBenchmarkTests
    {
        private readonly ITestOutputHelper _output;

        public TumSiemThroughputBenchmarkTests(ITestOutputHelper output)
        {
            _output = output;
        }

        [Fact]
        public async Task RingBuffer_InMemoryBurst_NoDiskFlush_Exceeds_50000_EPS()
        {
            const int targetEvents = 100_000;
            var tcs = new TaskCompletionSource<bool>();
            long processedCount = 0;

            await using var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions
                {
                    Capacity = 200_000,
                    BatchSize = 10_000,
                    FlushIntervalMs = 10,
                    DropOnOverflow = false
                },
                (batch, ct) =>
                {
                    long current = Interlocked.Add(ref processedCount, batch.Count);
                    if (current >= targetEvents)
                    {
                        tcs.TrySetResult(true);
                    }
                    return Task.CompletedTask;
                });

            // Pre-create sample log entry to isolate in-memory channel throughput
            var sample = new TumLogEntry
            {
                LogId = "bench-entry",
                EventName = "TELEMETRY.METRIC",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                ApplicationName = "TUM-Benchmark-Engine",
                Environment = "Benchmark",
                ClientIp = "127.0.0.1",
                PayloadSanitized = "Synthetic telemetry ping payload for in-memory RingBuffer micro-benchmark"
            };

            var sw = Stopwatch.StartNew();

            for (int i = 0; i < targetEvents; i++)
            {
                ingestor.TryEnqueue(sample);
            }

            var timeoutTask = Task.Delay(5000);
            var finished = await Task.WhenAny(tcs.Task, timeoutTask);
            sw.Stop();

            Assert.Same(tcs.Task, finished);

            double seconds = sw.Elapsed.TotalSeconds;
            double eps = targetEvents / seconds;
            int coreCount = Environment.ProcessorCount;
            double epsPerCore = eps / coreCount;

            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Mode: RAM-only RingBuffer burst (no disk write-flush, no persistent sink)");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Total Events: {targetEvents:N0} in {seconds:F4}s");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] In-Memory Burst EPS: {eps:N0} events/sec");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Processor Cores: {coreCount} ({Environment.OSVersion})");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] In-Memory EPS per Core: {epsPerCore:N0} events/sec/core");

            // In-memory RingBuffer micro-benchmark floor (> 50,000 EPS RAM channel burst)
            Assert.True(eps >= 50_000, $"Expected at least 50,000 in-memory EPS, but observed {eps:N0} EPS");
        }
    }
}
