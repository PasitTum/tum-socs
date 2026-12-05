// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class CachedLedgerIntegrityVerifierTests
{
    private sealed class StubLedgerStorage : ITamperProofLogStorage
    {
        private readonly TaskCompletionSource _scanStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource<bool> _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _verifyCalls;

        public int VerifyCalls => Volatile.Read(ref _verifyCalls);
        public Task ScanStarted => _scanStarted.Task;

        public void Complete(bool intact) => _gate.TrySetResult(intact);
        public void Fail(Exception ex) => _gate.TrySetException(ex);

        public void ResetGate() => _gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _verifyCalls);
            _scanStarted.TrySetResult();
            return await _gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    private sealed class StubTargetProvider : ITamperProofLogStorage, ILedgerStorageTargetProvider
    {
        public ITamperProofLogStorage ActiveTarget { get; set; }

        public StubTargetProvider(ITamperProofLogStorage initial) => ActiveTarget = initial;
        public ITamperProofLogStorage ResolveCurrentStorage() => ActiveTarget;

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => ActiveTarget.AppendEntryAsync(entry, cancellationToken);

        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => ActiveTarget.AppendEntries(entries, cancellationToken);

        public Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
            => ActiveTarget.VerifyChainIntegrityAsync(cancellationToken);

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => ActiveTarget.GetRecentEntriesAsync(count, cancellationToken);

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => ActiveTarget.ExportComplianceAuditLogAsync(fromUtc, toUtc, cancellationToken);
    }

    [Fact]
    public async Task SingleFlight_And_BoundedWait_FailClosed_While_LargeLedgerScan_Runs()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledger = new StubLedgerStorage();

        // 10 concurrent calls while scan is slow -> must trigger only 1 background scan and fail closed (false) within bounded wait
        var concurrent = Enumerable.Range(0, 10)
            .Select(_ => verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25)))
            .ToArray();
        await ledger.ScanStarted.WaitAsync(TimeSpan.FromSeconds(2));
        bool[] initialResults = await Task.WhenAll(concurrent);

        Assert.All(initialResults, r => Assert.False(r));
        Assert.Equal(1, ledger.VerifyCalls);

        // Once the background scan completes, waiting deterministically returns true from cache without triggering another scan
        ledger.Complete(true);
        var deadline = DateTime.UtcNow.AddSeconds(2);
        bool cached = false;
        while (DateTime.UtcNow < deadline)
        {
            cached = await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25));
            if (cached) break;
            await Task.Yield();
        }

        Assert.True(cached);
        Assert.Equal(1, ledger.VerifyCalls);
    }

    [Fact]
    public async Task Cache_Is_Isolated_Per_Resolved_Tenant_Ledger()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledgerA = new StubLedgerStorage();
        var ledgerB = new StubLedgerStorage();
        var router = new StubTargetProvider(ledgerA);

        ledgerA.Complete(true);
        Assert.True(await verifier.GetChainIntegrityAsync(router, TimeSpan.FromSeconds(1)));

        // Switch active tenant target on the same router instance -> must NOT reuse ledgerA's cached true
        router.ActiveTarget = ledgerB;
        ledgerB.Complete(false);
        Assert.False(await verifier.GetChainIntegrityAsync(router, TimeSpan.FromSeconds(1)));
        Assert.Equal(1, ledgerA.VerifyCalls);
        Assert.Equal(1, ledgerB.VerifyCalls);
    }

    [Fact]
    public async Task Scan_Exception_Fails_Closed_Without_Caching_Negative_Verdict()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5));
        var ledger = new StubLedgerStorage();
        ledger.Fail(new InvalidOperationException("transient IO error"));

        Assert.False(await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromSeconds(1)));
        Assert.Equal(1, ledger.VerifyCalls);

        // Next call must retry immediately when storage recovers
        ledger.ResetGate();
        ledger.Complete(true);
        Assert.True(await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromSeconds(1)));
        Assert.Equal(2, ledger.VerifyCalls);
    }
}
