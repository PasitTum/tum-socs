// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>TS-20 / CWE-400: the anonymous status route must not run a full WORM chain scan per request.</summary>
public class WormIntegrityMonitorTests
{
    private sealed class CountingStorage : ITamperProofLogStorage
    {
        private int _verifyCalls;
        public int VerifyCalls => Volatile.Read(ref _verifyCalls);
        public bool Intact { get; set; } = true;
        public TaskCompletionSource? Gate { get; set; }

        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _verifyCalls);
            if (Gate != null) await Gate.Task;
            return Intact;
        }

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 11, 29, 6, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public async Task Repeated_Status_Requests_Within_MaxAge_Run_One_Verification()
    {
        var storage = new CountingStorage();
        var monitor = new WormIntegrityMonitor(storage, new ManualClock());
        var controller = new StatusController(storage, new SigmaRuleEngine(), new TumLogOptions(),
            Options.Create(new SiemServerOptions()), integrityMonitor: monitor);

        for (int i = 0; i < 50; i++)
        {
            var status = Assert.IsType<SystemStatusResponse>(Assert.IsType<OkObjectResult>(await controller.GetStatus(CancellationToken.None)).Value);
            Assert.True(status.ChainIntact);
            Assert.NotNull(status.ChainVerifiedAtUtc);
        }

        Assert.Equal(1, storage.VerifyCalls);
    }

    [Fact]
    public async Task Stale_Verdict_Is_Served_Immediately_While_One_Background_Refresh_Runs()
    {
        var storage = new CountingStorage();
        var clock = new ManualClock();
        var monitor = new WormIntegrityMonitor(storage, clock, maxAge: TimeSpan.FromMinutes(5));
        Assert.True((await monitor.GetAsync())!.ChainIntact);

        clock.Now += TimeSpan.FromMinutes(6);
        storage.Intact = false;
        storage.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); // a slow, large ledger

        for (int i = 0; i < 20; i++)
        {
            var served = await monitor.GetAsync().WaitAsync(TimeSpan.FromSeconds(2)); // never blocks on the scan
            Assert.True(served!.ChainIntact);                                        // previous verdict
        }

        var refresh = monitor.PendingRefresh!;
        Assert.False(refresh.IsCompleted);
        storage.Gate.SetResult();
        await refresh.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(2, storage.VerifyCalls);                                         // exactly one refresh for 20 stale requests
        Assert.False(monitor.Current!.ChainIntact);
    }

    [Fact]
    public async Task Concurrent_Cold_Start_Requests_Share_One_Verification()
    {
        var storage = new CountingStorage { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var monitor = new WormIntegrityMonitor(storage, new ManualClock());

        var callers = Enumerable.Range(0, 25).Select(_ => Task.Run(monitor.GetAsync)).ToList();
        await Task.Delay(50);
        storage.Gate.SetResult();
        var results = await Task.WhenAll(callers);

        Assert.All(results, r => Assert.True(r!.ChainIntact));
        Assert.Equal(1, storage.VerifyCalls);
    }

    [Fact]
    public async Task Authenticated_Verification_Result_Refreshes_The_Cache_Without_A_Scan()
    {
        var storage = new CountingStorage();
        var clock = new ManualClock();
        var monitor = new WormIntegrityMonitor(storage, clock);

        monitor.Record(false);
        var verdict = await monitor.GetAsync();

        Assert.False(verdict!.ChainIntact);
        Assert.Equal(clock.Now, verdict.VerifiedAtUtc);
        Assert.Equal(0, storage.VerifyCalls);
    }

    [Fact]
    public async Task Failed_Background_Verification_Keeps_The_Previous_Verdict_And_Retries_Later()
    {
        var storage = new ThrowingOnceStorage();
        var clock = new ManualClock();
        var monitor = new WormIntegrityMonitor(storage, clock, maxAge: TimeSpan.FromMinutes(1));

        Assert.Null(await monitor.GetAsync());   // first verification threw: no verdict yet, nothing cached as healthy
        Assert.True((await monitor.GetAsync())!.ChainIntact);
    }

    private sealed class ThrowingOnceStorage : ITamperProofLogStorage
    {
        private int _calls;

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => Interlocked.Increment(ref _calls) == 1 ? throw new System.IO.IOException("disk busy") : Task.FromResult(true);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());
        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }
}
