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
    /// Single-flight, bounded-wait, fail-closed integrity verification cache keyed per concrete
    /// <see cref="ITamperProofLogStorage"/> instance so multi-million-event WORM ledgers never block
    /// dashboard or compliance HTTP endpoints.
    /// </summary>
    public sealed class CachedLedgerIntegrityVerifier
    {
        public static readonly TimeSpan DefaultCacheTtl = TimeSpan.FromMinutes(5);
        public static readonly TimeSpan DefaultStaleGrace = TimeSpan.FromMinutes(10);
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
        private readonly TimeSpan _staleGrace;

        public CachedLedgerIntegrityVerifier(TimeSpan? cacheTtl = null, TimeSpan? staleGrace = null)
        {
            _cacheTtl = cacheTtl ?? DefaultCacheTtl;
            _staleGrace = staleGrace ?? DefaultStaleGrace;
        }

        public async Task<bool> GetChainIntegrityAsync(
            ITamperProofLogStorage storage,
            TimeSpan? boundedWait = null,
            CancellationToken cancellationToken = default)
        {
            if (storage == null) throw new ArgumentNullException(nameof(storage));

            var state = _states.GetValue(storage, _ => new State());
            DateTimeOffset now = DateTimeOffset.UtcNow;
            Task<bool> task;
            bool hasObservation = false;
            bool observedIntact = false;

            lock (state.Lock)
            {
                if (state.HasSnapshot && (now - state.VerifiedAtUtc) <= _cacheTtl)
                {
                    return state.ChainIntact;
                }

                if (state.HasSnapshot && (now - state.VerifiedAtUtc) <= _staleGrace)
                {
                    hasObservation = true;
                    observedIntact = state.ChainIntact;
                }

                if (state.InFlight == null || state.InFlight.IsCompleted)
                {
                    state.InFlight = RunVerificationAsync(storage, state);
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

            lock (state.Lock)
            {
                if (state.HasSnapshot && (DateTimeOffset.UtcNow - state.VerifiedAtUtc) <= _staleGrace)
                {
                    return state.ChainIntact;
                }
            }

            // Fail closed while an initial or expired multi-GB ledger scan is still running.
            return hasObservation && observedIntact;
        }

        private static async Task<bool> RunVerificationAsync(ITamperProofLogStorage storage, State state)
        {
            try
            {
                bool intact = await Task.Run(() => storage.VerifyChainIntegrityAsync(CancellationToken.None)).ConfigureAwait(false);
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
                lock (state.Lock)
                {
                    state.HasSnapshot = true;
                    state.ChainIntact = false;
                    state.VerifiedAtUtc = DateTimeOffset.UtcNow;
                }
                return false;
            }
        }
    }
}
