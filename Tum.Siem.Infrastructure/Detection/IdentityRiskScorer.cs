// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.RegularExpressions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Contracts.Detection;
using Tum.Siem.Application.Ports.Detection;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Risk-based alerting per identity: each risky event (a Sigma match or a risk score of at least
/// <see cref="MinEventRisk"/>) adds its risk to the identity it names (UserId), summed over a rolling
/// <see cref="Window"/>. An identity that crosses <see cref="Threshold"/> raises one RBA alert per window, so many
/// individually low-severity signals about the same account surface as one prioritized case.
/// ponytail: in memory per instance (capped at <see cref="MaxIdentities"/>, oldest evicted); persisting the
/// contributions to ClickHouse is the upgrade path for multi-replica scoring and multi-day windows.
/// </summary>
public sealed class IdentityRiskScorer : IIdentityRiskView
{
    public const double Threshold = 150;
    public const double MinEventRisk = 40;
    public const int MaxIdentities = 100_000;
    public static readonly TimeSpan Window = TimeSpan.FromHours(24);

    private static readonly Regex NonHuman = new(
        @"^(svc[-_]|sa[-_]|app[:/-]|spn[:/-]|client[_-]?id[:=]|system:serviceaccount:)|(\$|[-_]svc|[-_]bot|[-_]sa)$|@.*\.iam\.gserviceaccount\.com$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(50));

    private sealed record Contribution(DateTimeOffset At, double Risk, string? Rule);

    private sealed class Entity
    {
        public readonly Queue<Contribution> Contributions = new();
        public DateTimeOffset LastSeen;
        public DateTimeOffset? AlertedUntil;
    }

    private readonly Dictionary<string, Entity> _entities = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public IdentityRiskScorer(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Adds the event's risk to its identity; returns the identity's state when this event crosses the threshold.</summary>
    public IdentityRiskDto? Observe(TumLogEntry entry, IReadOnlyList<SigmaMatchResult> matches, double riskScore)
    {
        string? identity = string.IsNullOrWhiteSpace(entry.UserId) ? null : entry.UserId.Trim();
        // Low/informational detections (e.g. the token-use base rule that only feeds a correlation) carry no risk here.
        matches = matches.Where(m => m.IsCorrelation || m.Level >= SigmaRuleLevel.Medium).ToList();
        if (identity == null || (matches.Count == 0 && riskScore < MinEventRisk))
        {
            return null;
        }

        DateTimeOffset at = entry.TimestampUtc == default ? _time.GetUtcNow() : entry.TimestampUtc;
        string? rule = matches.OrderByDescending(m => m.IsCorrelation).Select(m => m.RuleTitle).FirstOrDefault();

        lock (_lock)
        {
            if (!_entities.TryGetValue(identity, out var entity))
            {
                if (_entities.Count >= MaxIdentities)
                {
                    foreach (var key in _entities.OrderBy(kv => kv.Value.LastSeen).Take(MaxIdentities / 10).Select(kv => kv.Key).ToList())
                    {
                        _entities.Remove(key);
                    }
                }

                entity = new Entity();
                _entities[identity] = entity;
            }

            entity.LastSeen = at;
            entity.Contributions.Enqueue(new Contribution(at, Math.Max(riskScore, matches.Count > 0 ? MinEventRisk : 0), rule));
            Trim(entity, at);

            var state = Snapshot(identity, entity);
            if (state.AboveThreshold && (entity.AlertedUntil is null || at > entity.AlertedUntil))
            {
                entity.AlertedUntil = at + Window;   // one RBA alert per identity per window
                return state;
            }

            return null;
        }
    }

    /// <summary>Identities with risk in the current window, highest first.</summary>
    public IReadOnlyList<IdentityRiskDto> Top(int limit = 50)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            foreach (var entity in _entities.Values)
            {
                Trim(entity, now);
            }

            return _entities
                .Where(kv => kv.Value.Contributions.Count > 0)
                .Select(kv => Snapshot(kv.Key, kv.Value))
                .OrderByDescending(e => e.RiskScore)
                .Take(Math.Clamp(limit, 1, 500))
                .ToList();
        }
    }

    public static string KindOf(string identity)
    {
        try
        {
            return NonHuman.IsMatch(identity) ? "non-human" : "human";
        }
        catch (RegexMatchTimeoutException)
        {
            return "human";
        }
    }

    private static void Trim(Entity entity, DateTimeOffset now)
    {
        while (entity.Contributions.Count > 0 && now - entity.Contributions.Peek().At > Window)
        {
            entity.Contributions.Dequeue();
        }
    }

    private static IdentityRiskDto Snapshot(string identity, Entity entity)
    {
        double score = Math.Round(entity.Contributions.Sum(c => c.Risk), 1);
        return new IdentityRiskDto
        {
            Identity = identity,
            Kind = KindOf(identity),
            RiskScore = score,
            Contributions = entity.Contributions.Count,
            TopRules = entity.Contributions.Where(c => c.Rule != null).GroupBy(c => c.Rule!)
                .OrderByDescending(g => g.Sum(c => c.Risk)).Take(5).Select(g => g.Key).ToList(),
            LastSeenUtc = entity.LastSeen,
            AboveThreshold = score >= Threshold
        };
    }
}
