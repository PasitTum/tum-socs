// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Services;

/// <summary>
/// Creates the schema of every columnar sink that is an enabled log destination.
/// Retries with capped exponential backoff so the server can start before the store
/// is reachable; until a sink is initialized, writes to it are recorded in
/// <see cref="TumLogEntry.FailedSinks"/> by the dispatcher instead of being lost silently.
/// </summary>
public sealed class ColumnarStorageInitializer : BackgroundService
{
    private static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(30);

    private readonly IReadOnlyList<IColumnarSinkAdapter> _adapters;
    private readonly ILogger<ColumnarStorageInitializer> _logger;
    private readonly TimeSpan _initialRetryDelay;

    public ColumnarStorageInitializer(
        IEnumerable<IColumnarSinkAdapter> adapters,
        TumLogOptions options,
        ILogger<ColumnarStorageInitializer> logger,
        TimeSpan? initialRetryDelay = null)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        ArgumentNullException.ThrowIfNull(options);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _initialRetryDelay = initialRetryDelay ?? TimeSpan.FromSeconds(1);

        var destinations = options.Destinations
            .Where(d => d.IsEnabled)
            .Select(d => d.SinkType)
            .ToHashSet();

        // Only touch sinks that are actually log destinations: initializing an unused
        // DuckDB adapter would create a database file nobody asked for.
        _adapters = adapters
            .Where(a => a.IsEnabled && destinations.Contains(a.SinkType))
            .ToList();
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken)
        => Task.WhenAll(_adapters.Select(a => InitializeWithRetryAsync(a, stoppingToken)));

    private async Task InitializeWithRetryAsync(IColumnarSinkAdapter adapter, CancellationToken stoppingToken)
    {
        TimeSpan delay = _initialRetryDelay;
        for (int attempt = 1; !stoppingToken.IsCancellationRequested; attempt++)
        {
            try
            {
                await adapter.InitializeAsync(stoppingToken).ConfigureAwait(false);
                _logger.LogInformation("Columnar sink {SinkType} initialized after {Attempts} attempt(s).", adapter.SinkType, attempt);
                return;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Columnar sink {SinkType} initialization attempt {Attempt} failed; retrying in {Delay}.",
                    adapter.SinkType, attempt, delay);
            }

            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, MaxRetryDelay.Ticks));
        }
    }
}
