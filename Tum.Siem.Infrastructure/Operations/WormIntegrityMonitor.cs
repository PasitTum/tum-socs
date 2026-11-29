// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Last known WORM chain-integrity verdict for cheap, unauthenticated health reporting.
/// A full chain verification reads the whole ledger, so callers that anyone can reach (the anonymous
/// <c>/api/status</c>) must never run one per request (CWE-400). They read <see cref="Current"/> and call
/// <see cref="RequestRefreshIfStale"/>, which starts at most one background verification at a time and
/// only once the cached verdict is older than <see cref="MaxAge"/>. Authenticated verify endpoints, which run a
/// full verification anyway, publish their result through <see cref="Record"/>.
/// </summary>
public sealed class WormIntegrityMonitor : IWormIntegrityStatus
{
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromMinutes(5);

    private readonly ITamperProofLogStorage _storage;
    private readonly TimeProvider _time;
    private readonly ILogger<WormIntegrityMonitor> _logger;
    private volatile WormIntegritySnapshot? _current;
    private Task? _pending;

    public WormIntegrityMonitor(
        ITamperProofLogStorage storage,
        TimeProvider? timeProvider = null,
        TimeSpan? maxAge = null,
        ILogger<WormIntegrityMonitor>? logger = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _time = timeProvider ?? TimeProvider.System;
        MaxAge = maxAge ?? DefaultMaxAge;
        _logger = logger ?? NullLogger<WormIntegrityMonitor>.Instance;
    }

    /// <summary>How long a verdict is served before a background re-verification is started.</summary>
    public TimeSpan MaxAge { get; }

    /// <summary>The last completed verification, or null if none has completed yet.</summary>
    public WormIntegritySnapshot? Current => _current;

    /// <summary>The most recent background verification (running or finished), if any; exposed for tests and shutdown.</summary>
    public Task? PendingRefresh => Volatile.Read(ref _pending);

    /// <summary>
    /// Returns the cached verdict, starting a background re-verification if it is stale. Only before the very
    /// first verdict exists does it wait, and then every caller shares the one in-flight verification.
    /// </summary>
    public async Task<WormIntegritySnapshot?> GetAsync()
    {
        Task? pending = RequestRefreshIfStale();
        if (_current == null && pending != null)
        {
            await pending.ConfigureAwait(false);
        }

        return _current;
    }

    /// <summary>Publishes a verdict from a full verification that ran elsewhere.</summary>
    public void Record(bool chainIntact) => _current = new WormIntegritySnapshot(chainIntact, _time.GetUtcNow());

    /// <summary>
    /// Starts a background full verification if the verdict is missing or older than <see cref="MaxAge"/> and
    /// none is running. Never waits for it, so the caller's latency does not depend on ledger size.
    /// </summary>
    /// <returns>The in-flight verification (new or already running), or null when the verdict is fresh.</returns>
    public Task? RequestRefreshIfStale()
    {
        var current = _current;
        if (current != null && _time.GetUtcNow() - current.VerifiedAtUtc < MaxAge)
        {
            return null;
        }

        Task? existing = Volatile.Read(ref _pending);
        if (existing is { IsCompleted: false })
        {
            return existing; // single flight: share the running verification
        }

        // Publish the task before starting the work, atomically, so a concurrent caller either wins this race or
        // sees (and can await) the winner's task; never a window where a refresh runs but no task is visible.
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task? raced = Interlocked.CompareExchange(ref _pending, completion.Task, existing);
        if (!ReferenceEquals(raced, existing))
        {
            return raced;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                Record(await _storage.VerifyChainIntegrityAsync().ConfigureAwait(false));
            }
            catch (Exception ex)
            {
                // Keep the previous verdict; the next stale request retries.
                _logger.LogWarning(ex, "Background WORM chain verification failed.");
            }
            finally
            {
                completion.SetResult();
            }
        });
        return completion.Task;
    }

}
