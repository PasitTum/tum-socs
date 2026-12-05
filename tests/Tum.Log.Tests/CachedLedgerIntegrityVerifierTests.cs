// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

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
        private readonly TaskCompletionSource<bool> _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _verifyCalls;

        public int VerifyCalls => Volatile.Read(ref _verifyCalls);
        public void Complete(bool intact) => _gate.TrySetResult(intact);

        public Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public IReadOnlyList<Task<TamperProofReceipt>> AppendEntries(IReadOnlyList<TumLogEntry> entries, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _verifyCalls);
            return await _gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        public Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<TumLogEntry>>(Array.Empty<TumLogEntry>());

        public Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
            => Task.FromResult(string.Empty);
    }

    [Fact]
    public async Task SingleFlight_And_BoundedWait_FailClosed_While_LargeLedgerScan_Runs()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(10));
        var ledger = new StubLedgerStorage();

        // 10 concurrent calls while scan is slow -> must trigger only 1 background scan and fail closed (false) within bounded wait
        var concurrent = Enumerable.Range(0, 10)
            .Select(_ => verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25)))
            .ToArray();
        bool[] initialResults = await Task.WhenAll(concurrent);

        Assert.All(initialResults, r => Assert.False(r));
        Assert.Equal(1, ledger.VerifyCalls);

        // Once the background scan completes, subsequent calls return true from cache without triggering another scan
        ledger.Complete(true);
        await Task.Delay(30);

        bool cached = await verifier.GetChainIntegrityAsync(ledger, TimeSpan.FromMilliseconds(25));
        Assert.True(cached);
        Assert.Equal(1, ledger.VerifyCalls);
    }

    [Fact]
    public async Task Cache_Is_Isolated_Per_Ledger_Instance()
    {
        var verifier = new CachedLedgerIntegrityVerifier(TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(10));
        var ledgerA = new StubLedgerStorage();
        var ledgerB = new StubLedgerStorage();

        ledgerA.Complete(true);
        ledgerB.Complete(false);

        Assert.True(await verifier.GetChainIntegrityAsync(ledgerA, TimeSpan.FromMilliseconds(100)));
        Assert.False(await verifier.GetChainIntegrityAsync(ledgerB, TimeSpan.FromMilliseconds(100)));
    }
}
