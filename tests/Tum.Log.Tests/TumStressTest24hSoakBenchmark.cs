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
    /// [SYNTHETIC_BENCHMARK] Short-duration in-memory RingBuffer multi-cycle burst test.
    /// NOT a 24-hour soak test: executes 5 bursts of 100,000 events in RAM only with no persistent disk flush.
    /// Validates bounded managed heap growth across repeated RingBuffer drain cycles.
    /// Runs in <see cref="HeapMeasurementCollection"/> because GC.GetTotalMemory is process-wide:
    /// allocations from tests running in parallel would otherwise be counted as this test's growth.
    /// </summary>
    [Collection(HeapMeasurementCollection.Name)]
    public class TumRingBufferBurstCycleTests
    {
        private readonly ITestOutputHelper _output;

        public TumRingBufferBurstCycleTests(ITestOutputHelper output)
        {
            _output = output;
        }

        [Fact]
        public async Task RingBuffer_MultiCycleBurst_RAMOnly_NoDiskFlush_BoundedHeapGrowth()
        {
            const int cycles = 5;
            const int eventsPerCycle = 100_000;
            long totalProcessed = 0;

            var ingestor = new TumRingBufferIngestor(
                new TumRingBufferOptions
                {
                    Capacity = 200_000,
                    BatchSize = 10_000,
                    FlushIntervalMs = 5,
                    DropOnOverflow = false
                },
                (batch, ct) =>
                {
                    Interlocked.Add(ref totalProcessed, batch.Count);
                    return Task.CompletedTask;
                });

            // Warm up GC before baseline measurement
            GC.Collect(2, GCCollectionMode.Forced, true);
            GC.WaitForPendingFinalizers();
            GC.Collect(2, GCCollectionMode.Forced, true);
            long initialMemory = GC.GetTotalMemory(true);

            var sample = new TumLogEntry
            {
                LogId = "burst-entry",
                EventName = "BURST.CYCLE.TELEMETRY",
                Category = LogCategory.AuditTrail,
                Severity = "Information",
                ApplicationName = "TUM-RingBuffer-BurstTest",
                Environment = "SyntheticTest",
                ClientIp = "10.0.0.99",
                PayloadSanitized = "Synthetic in-memory RingBuffer burst cycle test event"
            };

            var sw = Stopwatch.StartNew();

            for (int cycle = 1; cycle <= cycles; cycle++)
            {
                var cycleSw = Stopwatch.StartNew();

                for (int i = 0; i < eventsPerCycle; i++)
                {
                    ingestor.TryEnqueue(sample);
                }

                // Await drain with timeout guard
                var drainDeadline = DateTime.UtcNow.AddSeconds(10);
                while (Interlocked.Read(ref totalProcessed) < cycle * eventsPerCycle && DateTime.UtcNow < drainDeadline)
                {
                    await Task.Delay(10);
                }
                cycleSw.Stop();

                double cycleEps = eventsPerCycle / Math.Max(0.0001, cycleSw.Elapsed.TotalSeconds);
                _output.WriteLine($"[Burst Cycle {cycle}/{cycles}] Processed {eventsPerCycle:N0} events in {cycleSw.Elapsed.TotalSeconds:F3}s ({cycleEps:N0} in-memory EPS)");
            }

            sw.Stop();
            await ingestor.FlushAsync();
            await ingestor.DisposeAsync();

            // Settle GC and compare managed heap memory
            GC.Collect(2, GCCollectionMode.Forced, true);
            GC.WaitForPendingFinalizers();
            GC.Collect(2, GCCollectionMode.Forced, true);
            long finalMemory = GC.GetTotalMemory(true);

            long deltaBytes = finalMemory - initialMemory;
            double deltaMb = deltaBytes / (1024.0 * 1024.0);

            _output.WriteLine("=================================================");
            _output.WriteLine("[SYNTHETIC_BENCHMARK] Scope: 5-cycle in-memory RingBuffer burst (NOT a 24h soak)");
            _output.WriteLine("[SYNTHETIC_BENCHMARK] Storage: RAM-only / no disk flush / no ClickHouse persistence");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Total Events Processed   : {totalProcessed:N0}");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Elapsed Duration         : {sw.Elapsed.TotalSeconds:F3}s");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Aggregate In-Memory EPS  : {(totalProcessed / Math.Max(0.0001, sw.Elapsed.TotalSeconds)):N0} EPS");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Processor Cores          : {Environment.ProcessorCount}");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Initial Managed Heap     : {initialMemory / (1024.0 * 1024.0):F2} MB");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Final Managed Heap       : {finalMemory / (1024.0 * 1024.0):F2} MB");
            _output.WriteLine($"[SYNTHETIC_BENCHMARK] Managed Heap Delta       : {deltaMb:F2} MB");
            _output.WriteLine("=================================================");

            // Bounded heap check across 500,000 in-memory events (< 8.0 MB managed heap growth allowing for test runner GC jitter)
            Assert.True(deltaMb < 8.0, $"Managed heap growth exceeded 8.0 MB threshold: observed {deltaMb:F2} MB");
            Assert.Equal(cycles * eventsPerCycle, totalProcessed);
        }
    }

    /// <summary>
    /// Tests that measure process-wide memory. xUnit runs non-parallel collections on their own,
    /// after all parallel collections have finished.
    /// </summary>
    [CollectionDefinition(Name, DisableParallelization = true)]
    public sealed class HeapMeasurementCollection
    {
        public const string Name = "Heap measurement (non-parallel)";
    }
}
