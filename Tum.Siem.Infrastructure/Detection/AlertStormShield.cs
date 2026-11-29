// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Risk;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Alert-storm clustering in front of the real dispatcher. Repeats of the same alert (title, source, action) beyond
/// <see cref="BurstPerWindow"/> within <see cref="Window"/> are held back and later reported as one summary, so a decoy
/// flood cannot bury a distinct low-volume high-severity alert: every distinct alert still goes straight through.
/// ponytail: in-memory per instance; summaries are flushed when the same alert recurs after its window or on
/// <see cref="FlushExpired"/> (called on every dispatch), so a storm that just stops is summarized on the next alert.
/// </summary>
public sealed class AlertStormShield : IAlertDispatcher
{
    public const int BurstPerWindow = 5;
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(60);

    private sealed class Bucket
    {
        public DateTimeOffset WindowStart;
        public int Count;
        public int Suppressed;
        public AlertNotification? Sample;
    }

    private readonly IAlertDispatcher _inner;
    private readonly TimeProvider _time;
    private readonly Dictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);
    private readonly object _lock = new();

    public AlertStormShield(IAlertDispatcher inner, TimeProvider? timeProvider = null)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Alerts held back so far (for diagnostics and tests).</summary>
    public long TotalSuppressed { get; private set; }

    public void RegisterChannel(AlertChannelConfig channel) => _inner.RegisterChannel(channel);

    public async Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alert);
        DateTimeOffset now = _time.GetUtcNow();
        string key = $"{alert.Title}|{alert.ClientIp}|{alert.StandardAction}";
        bool forward;
        List<AlertNotification> summaries;

        lock (_lock)
        {
            summaries = CollectExpiredLocked(now);
            if (!_buckets.TryGetValue(key, out var bucket))
            {
                bucket = new Bucket { WindowStart = now };
                _buckets[key] = bucket;
            }

            bucket.Count++;
            forward = bucket.Count <= BurstPerWindow;
            if (!forward)
            {
                bucket.Suppressed++;
                bucket.Sample = alert;
                TotalSuppressed++;
            }
        }

        int delivered = 0;
        foreach (var summary in summaries)
        {
            delivered += await _inner.DispatchAlertAsync(summary, cancellationToken).ConfigureAwait(false);
        }

        if (forward)
        {
            delivered += await _inner.DispatchAlertAsync(alert, cancellationToken).ConfigureAwait(false);
        }

        return delivered;
    }

    /// <summary>Sends the summaries of windows that have ended (also done on every dispatch).</summary>
    public async Task FlushExpired(CancellationToken cancellationToken = default)
    {
        List<AlertNotification> summaries;
        lock (_lock)
        {
            summaries = CollectExpiredLocked(_time.GetUtcNow());
        }

        foreach (var summary in summaries)
        {
            await _inner.DispatchAlertAsync(summary, cancellationToken).ConfigureAwait(false);
        }
    }

    private List<AlertNotification> CollectExpiredLocked(DateTimeOffset now)
    {
        var summaries = new List<AlertNotification>();
        foreach (var (key, bucket) in _buckets.Where(kv => now - kv.Value.WindowStart >= Window).ToList())
        {
            if (bucket.Suppressed > 0 && bucket.Sample is { } sample)
            {
                summaries.Add(new AlertNotification
                {
                    Title = $"Alert storm collapsed: {bucket.Suppressed} more '{sample.Title}'",
                    Description = $"{bucket.Count} identical alerts ('{sample.Title}' from {sample.ClientIp}) in {Window.TotalSeconds:F0} s; the first {BurstPerWindow} were delivered and {bucket.Suppressed} collapsed into this summary. Distinct alerts were not affected.",
                    RiskScore = sample.RiskScore,
                    SeverityBand = sample.SeverityBand >= RiskSeverityBand.High ? sample.SeverityBand : RiskSeverityBand.Medium,
                    ClientIp = sample.ClientIp,
                    Environment = sample.Environment,
                    StandardAction = "ALERT_STORM_SUMMARY",
                    MitreTechniques = sample.MitreTechniques
                });
            }

            _buckets.Remove(key);
        }

        return summaries;
    }

    public void Dispose() => _inner.Dispose();

    public ValueTask DisposeAsync() => _inner.DisposeAsync();
}
