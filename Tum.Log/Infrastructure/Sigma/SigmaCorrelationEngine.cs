// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Streaming evaluation of Sigma correlation rules. For every event that matched a referenced rule, the
    /// event is added to a sliding window (by event time) for its group-by key; when the aggregate meets the
    /// condition, one correlation match is produced and that group's window restarts, so a sustained burst
    /// alerts once per threshold crossing rather than on every further event.
    /// Memory is bounded per correlation by <see cref="MaxGroupsPerCorrelation"/>.
    /// </summary>
    internal sealed class SigmaCorrelationEngine
    {
        /// <summary>Distinct group keys tracked per correlation; expired groups are evicted first, then the oldest.</summary>
        public const int MaxGroupsPerCorrelation = 50_000;

        private readonly object _lock = new();
        private readonly Dictionary<string, CorrelationState> _states = new(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> _suppressed = new(StringComparer.OrdinalIgnoreCase);

        public int Count
        {
            get { lock (_lock) return _states.Count; }
        }

        public IReadOnlyList<SigmaRule> Rules
        {
            get { lock (_lock) return _states.Values.Select(s => s.Rule).ToList(); }
        }

        public bool Contains(string ruleId)
        {
            lock (_lock) return _states.ContainsKey(ruleId);
        }

        /// <summary>Adds or replaces a correlation rule (replacing resets its windows).</summary>
        public void Register(SigmaRule rule)
        {
            lock (_lock)
            {
                _states[rule.Id] = new CorrelationState(rule);
                RefreshSuppressionUnderLock();
            }
        }

        public bool Remove(string ruleId)
        {
            lock (_lock)
            {
                bool removed = _states.Remove(ruleId);
                RefreshSuppressionUnderLock();
                return removed;
            }
        }

        public void Clear()
        {
            lock (_lock)
            {
                _states.Clear();
                RefreshSuppressionUnderLock();
            }
        }

        /// <summary>Call after a correlation rule's <see cref="SigmaRule.Enabled"/> flag changes.</summary>
        public void RefreshSuppression()
        {
            lock (_lock) RefreshSuppressionUnderLock();
        }

        /// <summary>
        /// Rule ids/names whose own matches are not reported: referenced by at least one enabled correlation
        /// with <c>generate: false</c> (Sigma's default) and by none with <c>generate: true</c>.
        /// </summary>
        public bool IsSuppressed(string? ruleIdOrName)
        {
            if (string.IsNullOrEmpty(ruleIdOrName)) return false;
            var snapshot = _suppressed;
            return snapshot.Contains(ruleIdOrName);
        }

        /// <summary>
        /// Feeds one event into every enabled correlation that references a rule it matched.
        /// </summary>
        /// <param name="entry">The event.</param>
        /// <param name="matchedRuleIdentifiers">Ids and names of the detection rules this event matched.</param>
        public List<SigmaMatchResult> Process(TumLogEntry entry, ICollection<string> matchedRuleIdentifiers)
        {
            var results = new List<SigmaMatchResult>();
            if (matchedRuleIdentifiers.Count == 0)
            {
                return results;
            }

            List<CorrelationState> states;
            lock (_lock)
            {
                states = _states.Values.ToList();
            }

            foreach (var state in states)
            {
                if (!state.Rule.Enabled || !state.Correlation.Rules.Any(matchedRuleIdentifiers.Contains))
                {
                    continue;
                }

                var match = state.Observe(entry);
                if (match != null)
                {
                    results.Add(match);
                }
            }

            return results;
        }

        private void RefreshSuppressionUnderLock()
        {
            var suppressed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var state in _states.Values.Where(s => s.Rule.Enabled))
            {
                foreach (string reference in state.Correlation.Rules)
                {
                    (state.Correlation.Generate ? generated : suppressed).Add(reference);
                }
            }

            suppressed.ExceptWith(generated);
            _suppressed = suppressed;
        }

        private sealed class CorrelationState
        {
            private readonly object _gate = new();
            private readonly Dictionary<string, GroupWindow> _groups = new(StringComparer.Ordinal);

            public CorrelationState(SigmaRule rule)
            {
                Rule = rule;
                Correlation = rule.Correlation!;
            }

            public SigmaRule Rule { get; }
            public SigmaCorrelation Correlation { get; }

            public SigmaMatchResult? Observe(TumLogEntry entry)
            {
                var (key, display) = BuildGroupKey(entry);
                string? value = null;
                if (Correlation.Type == SigmaCorrelationType.ValueCount)
                {
                    SigmaFieldMap.TryGetValue(entry, Correlation.Field!, out value);
                }

                lock (_gate)
                {
                    if (!_groups.TryGetValue(key, out var group))
                    {
                        EnsureCapacity(entry.TimestampUtc);
                        group = new GroupWindow();
                        _groups[key] = group;
                    }

                    group.Add(entry.TimestampUtc, value);
                    group.EvictBefore(group.Newest - Correlation.Timespan);

                    long aggregate = Correlation.Type == SigmaCorrelationType.EventCount
                        ? group.Count
                        : group.DistinctValueCount();

                    if (!Correlation.Condition.IsSatisfiedBy(aggregate))
                    {
                        return null;
                    }

                    _groups.Remove(key); // restart the window: one alert per threshold crossing
                    return new SigmaMatchResult
                    {
                        RuleId = Rule.Id,
                        RuleTitle = Rule.Title,
                        Level = Rule.Level,
                        MitreTechniques = Rule.GetMitreTechniques(),
                        LogId = entry.LogId,
                        MatchedAtUtc = DateTimeOffset.UtcNow,
                        IsCorrelation = true,
                        GroupKey = display,
                        CorrelatedValue = aggregate
                    };
                }
            }

            private (string Key, string Display) BuildGroupKey(TumLogEntry entry)
            {
                if (Correlation.GroupBy.Count == 0)
                {
                    return ("*", "*");
                }

                var values = Correlation.GroupBy
                    .Select(field =>
                    {
                        SigmaFieldMap.TryGetValue(entry, field, out string? v); // validated at registration
                        return (field, v);
                    })
                    .ToList();

                // Unit separator keeps keys unambiguous even if a value contains ", " or "=".
                string key = string.Join("\u001f", values.Select(p => p.v ?? "\u0000"));
                string display = string.Join(", ", values.Select(p => $"{p.field}={p.v}"));
                return (key, display);
            }

            private void EnsureCapacity(DateTimeOffset now)
            {
                if (_groups.Count < MaxGroupsPerCorrelation)
                {
                    return;
                }

                var horizon = now - Correlation.Timespan;
                foreach (string expired in _groups.Where(g => g.Value.Newest < horizon).Select(g => g.Key).ToList())
                {
                    _groups.Remove(expired);
                }

                if (_groups.Count >= MaxGroupsPerCorrelation)
                {
                    string oldest = _groups.MinBy(g => g.Value.Newest).Key;
                    _groups.Remove(oldest);
                }
            }
        }

        private sealed class GroupWindow
        {
            private readonly List<(DateTimeOffset Timestamp, string? Value)> _items = new();

            public DateTimeOffset Newest { get; private set; } = DateTimeOffset.MinValue;

            public int Count => _items.Count;

            public void Add(DateTimeOffset timestamp, string? value)
            {
                _items.Add((timestamp, value));
                if (timestamp > Newest) Newest = timestamp;
            }

            /// <summary>Drops events older than the window start; tolerates out-of-order arrival.</summary>
            public void EvictBefore(DateTimeOffset windowStart) => _items.RemoveAll(i => i.Timestamp < windowStart);

            public long DistinctValueCount()
                => _items.Where(i => !string.IsNullOrEmpty(i.Value)).Select(i => i.Value!).Distinct(StringComparer.OrdinalIgnoreCase).LongCount();
        }
    }
}
