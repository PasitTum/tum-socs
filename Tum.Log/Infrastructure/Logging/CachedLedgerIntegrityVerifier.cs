// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Optional capability for routing wrappers (such as <c>TenantRoutedLedger</c>) to expose the
    /// concrete <see cref="ITamperProofLogStorage"/> chain for the current tenant before caching or
    /// starting background verification.
    /// </summary>
    public interface ILedgerStorageTargetProvider
    {
        ITamperProofLogStorage ResolveCurrentStorage();
    }

    /// <summary>
    /// Single-flight, bounded-wait, fail-closed integrity verification cache keyed per concrete
    /// <see cref="ITamperProofLogStorage"/> instance so multi-million-event WORM ledgers never block
    /// dashboard or compliance HTTP endpoints.
    /// </summary>
    public sealed class CachedLedgerIntegrityVerifier
    {
        public static readonly TimeSpan DefaultCacheTtl = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan DefaultBoundedWait = TimeSpan.FromMilliseconds(250);

        private sealed class State
        {
            public readonly object Lock = new();
            public bool HasSnapshot;
            public bool ChainIntact;
            public DateTimeOffset VerifiedAtUtc;
            public Task<bool>? InFlight;
        }

        private readonly ConditionalWeakTable<ITamperProofLogStorage, State> _states = new();
        private readonly TimeSpan _cacheTtl;

        public CachedLedgerIntegrityVerifier(TimeSpan? cacheTtl = null)
        {
            _cacheTtl = cacheTtl ?? DefaultCacheTtl;
        }

        public async Task<bool> GetChainIntegrityAsync(
            ITamperProofLogStorage storage,
            TimeSpan? boundedWait = null,
            CancellationToken cancellationToken = default)
        {
            if (storage == null) throw new ArgumentNullException(nameof(storage));

            // Resolve the tenant's concrete ledger before cache lookup or background scan.
            ITamperProofLogStorage target = storage is ILedgerStorageTargetProvider provider
                ? provider.ResolveCurrentStorage()
                : storage;

            var state = _states.GetValue(target, _ => new State());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            Task<bool> task;

            lock (state.Lock)
            {
                if (state.HasSnapshot && (now - state.VerifiedAtUtc) <= _cacheTtl)
                {
                    return state.ChainIntact;
                }

                if (state.InFlight == null || state.InFlight.IsCompleted)
                {
                    state.InFlight = RunVerificationAsync(target, state);
                }

                task = state.InFlight;
            }

            TimeSpan wait = boundedWait ?? DefaultBoundedWait;
            if (wait > TimeSpan.Zero)
            {
                var delay = Task.Delay(wait, cancellationToken);
                var finished = await Task.WhenAny(task, delay).ConfigureAwait(false);
                if (finished == task)
                {
                    return await task.ConfigureAwait(false);
                }
            }

            cancellationToken.ThrowIfCancellationRequested();

            // Fail closed whenever no fresh cached verdict is available within boundedWait.
            return false;
        }

        private static async Task<bool> RunVerificationAsync(ITamperProofLogStorage target, State state)
        {
            try
            {
                bool intact = await Task.Run(() => target.VerifyChainIntegrityAsync(CancellationToken.None)).ConfigureAwait(false);
                lock (state.Lock)
                {
                    state.HasSnapshot = true;
                    state.ChainIntact = intact;
                    state.VerifiedAtUtc = DateTimeOffset.UtcNow;
                }
                return intact;
            }
            catch
            {
                // Do not cache transient scan exceptions as fresh negative verdicts; fail closed for this call.
                return false;
            }
        }
    }
}
