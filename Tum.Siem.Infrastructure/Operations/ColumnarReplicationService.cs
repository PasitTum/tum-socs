// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Runs each <see cref="ColumnarLedgerReplicator"/> continuously: drains the ledger in full batches while
/// behind, polls when caught up, and backs off (capped exponential) while the sink is unreachable.
/// Ingestion never waits on the columnar store; the WORM ledger is the source of truth and the store
/// catches up from its checkpoint.
/// </summary>
public sealed class ColumnarReplicationService : BackgroundService
{
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);

    private readonly IReadOnlyList<ColumnarLedgerReplicator> _replicators;
    private readonly ILogger<ColumnarReplicationService> _logger;
    private readonly TimeSpan _pollInterval;
    private readonly TimeSpan _initialRetryDelay;

    public ColumnarReplicationService(
        IEnumerable<ColumnarLedgerReplicator> replicators,
        ILogger<ColumnarReplicationService> logger,
        TimeSpan? pollInterval = null,
        TimeSpan? initialRetryDelay = null)
    {
        _replicators = (replicators ?? throw new ArgumentNullException(nameof(replicators))).ToList();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _pollInterval = pollInterval ?? TimeSpan.FromSeconds(1);
        _initialRetryDelay = initialRetryDelay ?? TimeSpan.FromSeconds(1);
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
        => Task.WhenAll(_replicators.Select(r => RunAsync(r, stoppingToken)));

    private async Task RunAsync(ColumnarLedgerReplicator replicator, CancellationToken stoppingToken)
    {
        TimeSpan retryDelay = _initialRetryDelay;
        bool failing = false;

        while (!stoppingToken.IsCancellationRequested)
        {
            TimeSpan wait;
            try
            {
                int written = await replicator.ReplicateBatchAsync(stoppingToken).ConfigureAwait(false);
                if (failing)
                {
                    _logger.LogInformation("Replication to {Sink} recovered at {Checkpoint}.", replicator.SinkType, replicator.Checkpoint);
                    failing = false;
                }

                retryDelay = _initialRetryDelay;
                wait = written >= replicator.BatchSize ? TimeSpan.Zero : _pollInterval;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Replication to {Sink} failed at {Checkpoint}; retrying in {Delay}.",
                    replicator.SinkType, replicator.Checkpoint, retryDelay);
                failing = true;
                wait = retryDelay;
                retryDelay = TimeSpan.FromTicks(Math.Min(retryDelay.Ticks * 2, MaxRetryDelay.Ticks));
            }

            if (wait > TimeSpan.Zero)
            {
                try
                {
                    await Task.Delay(wait, stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }
}
