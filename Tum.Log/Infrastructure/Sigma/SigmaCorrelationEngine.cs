// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Streaming evaluation of Sigma correlation rules. For every event that matched a referenced rule, the
    /// event is added to a bounded event-time sliding window <c>[Newest - Timespan, Newest]</c> for its group-by key;
    /// out-of-order arrivals within the active window are counted, while events older than <c>Newest - Timespan</c>
    /// exceed allowed lateness and are dropped without modifying window state. When the aggregate satisfies the condition,
    /// one correlation match is produced and that group's window restarts so sustained bursts alert once per crossing.
    /// Memory is bounded per correlation by <see cref="MaxGroupsPerCorrelation"/>.
    /// </summary>
    internal sealed class SigmaCorrelationEngine
    {
        /// <summary>Distinct group keys tracked per correlation; expired groups are evicted first, then the oldest.</summary>
        public const int MaxGroupsPerCorrelation = 50_000;

        /// <summary>Upper bound on queued events within a single group window to prevent unbounded growth if timestamps stall.</summary>
        private const int MaxRetainedEventsPerGroup = 100_000;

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
        public void Register(SigmaRule rule, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                _states[rule.Id] = new CorrelationState(rule);
                RefreshSuppressionUnderLock(aliasToCanonicalId);
            }
        }

        public bool Remove(string ruleId, IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock)
            {
                bool removed = _states.Remove(ruleId);
                RefreshSuppressionUnderLock(aliasToCanonicalId);
                return removed;
            }
        }

        public void Clear()
        {
            lock (_lock)
            {
                _states.Clear();
                RefreshSuppressionUnderLock(null);
            }
        }

        /// <summary>Call after a correlation rule's <see cref="SigmaRule.Enabled"/> flag or base rule identities change.</summary>
        public void RefreshSuppression(IReadOnlyDictionary<string, string>? aliasToCanonicalId = null)
        {
            lock (_lock) RefreshSuppressionUnderLock(aliasToCanonicalId);
        }

        /// <summary>
        /// Snapshots both the current suppressed canonical rule set and active correlation rules under a single lock
        /// acquisition, then evaluates incoming matches consistently against that same correlation state.
        /// </summary>
        public List<SigmaMatchResult> Process(
            TumLogEntry entry,
            ICollection<string> matchedRuleIdentifiers,
            out HashSet<string> suppressedCanonicalIds)
        {
            List<CorrelationState> states;
            lock (_lock)
            {
                suppressedCanonicalIds = _suppressed;
                if (matchedRuleIdentifiers.Count == 0 || _states.Count == 0)
                {
                    return new List<SigmaMatchResult>();
                }

                states = _states.Values.ToList();
            }

            var results = new List<SigmaMatchResult>();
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

        public static bool IsRuleSuppressed(SigmaRule rule, HashSet<string> suppressedSnapshot)
        {
            if (suppressedSnapshot.Count == 0) return false;
            if (suppressedSnapshot.Contains(rule.Id)) return true;
            return !string.IsNullOrWhiteSpace(rule.Name) && suppressedSnapshot.Contains(rule.Name!);
        }

        private void RefreshSuppressionUnderLock(IReadOnlyDictionary<string, string>? aliasToCanonicalId)
        {
            var suppressed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var generated = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var state in _states.Values.Where(s => s.Rule.Enabled))
            {
                foreach (string reference in state.Correlation.Rules)
                {
                    string canonical = aliasToCanonicalId != null && aliasToCanonicalId.TryGetValue(reference, out var resolved)
                        ? resolved
                        : reference;
                    (state.Correlation.Generate ? generated : suppressed).Add(canonical);
                }
            }

            suppressed.ExceptWith(generated);
            _suppressed = suppressed;
        }

        internal static DateTimeOffset SafeSubtractWindow(DateTimeOffset timestamp, TimeSpan window)
        {
            if (window <= TimeSpan.Zero) return timestamp;
            return (timestamp - DateTimeOffset.MinValue) <= window
                ? DateTimeOffset.MinValue
                : timestamp - window;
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
                        group = new GroupWindow(Correlation.Type == SigmaCorrelationType.ValueCount);
                        _groups[key] = group;
                    }
                    else if (group.Count > 0)
                    {
                        // Explicit bounded lateness: events older than [Newest - Timespan] are outside the active window.
                        DateTimeOffset activeStart = SafeSubtractWindow(group.Newest, Correlation.Timespan);
                        if (entry.TimestampUtc < activeStart)
                        {
                            return null;
                        }
                    }

                    group.Add(entry.TimestampUtc, value);
                    DateTimeOffset windowStart = SafeSubtractWindow(group.Newest, Correlation.Timespan);
                    group.EvictBefore(windowStart);

                    long aggregate = group.Aggregate;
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
                        SigmaFieldMap.TryGetValue(entry, field, out string? v);
                        return (field, v);
                    })
                    .ToList();

                // Length-prefixed tokens keep null ("N") and arbitrary string values unambiguous.
                string key = string.Join("|", values.Select(p => p.v == null ? "N" : $"S{p.v.Length}:{p.v}"));
                string display = string.Join(", ", values.Select(p => $"{p.field}={p.v}"));
                return (key, display);
            }

            private void EnsureCapacity(DateTimeOffset now)
            {
                if (_groups.Count < MaxGroupsPerCorrelation)
                {
                    return;
                }

                DateTimeOffset horizon = SafeSubtractWindow(now, Correlation.Timespan);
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
            private readonly bool _isValueCount;
            private readonly PriorityQueue<DateTimeOffset, DateTimeOffset>? _eventTimestamps;
            private readonly Dictionary<string, DateTimeOffset>? _latestValueTimestamps;
            private readonly PriorityQueue<(string Value, DateTimeOffset Timestamp), DateTimeOffset>? _valueQueue;

            public GroupWindow(bool isValueCount)
            {
                _isValueCount = isValueCount;
                if (isValueCount)
                {
                    _latestValueTimestamps = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
                    _valueQueue = new PriorityQueue<(string Value, DateTimeOffset Timestamp), DateTimeOffset>();
                }
                else
                {
                    _eventTimestamps = new PriorityQueue<DateTimeOffset, DateTimeOffset>();
                }
            }

            public DateTimeOffset Newest { get; private set; } = DateTimeOffset.MinValue;

            public int Count => _isValueCount
                ? _latestValueTimestamps!.Count
                : _eventTimestamps!.Count;

            public long Aggregate => Count;

            public void Add(DateTimeOffset timestamp, string? value)
            {
                if (timestamp > Newest) Newest = timestamp;

                if (_isValueCount)
                {
                    if (string.IsNullOrEmpty(value))
                    {
                        return;
                    }

                    if (_latestValueTimestamps!.TryGetValue(value, out DateTimeOffset existingTs))
                    {
                        if (timestamp <= existingTs)
                        {
                            return;
                        }
                    }

                    _latestValueTimestamps[value] = timestamp;
                    _valueQueue!.Enqueue((value, timestamp), timestamp);

                    // Compact superseded entries periodically so memory stays O(distinctValues).
                    if (_valueQueue.Count > (_latestValueTimestamps.Count * 2) + 64)
                    {
                        _valueQueue.Clear();
                        foreach (var kvp in _latestValueTimestamps)
                        {
                            _valueQueue.Enqueue((kvp.Key, kvp.Value), kvp.Value);
                        }
                    }

                    return;
                }

                if (_eventTimestamps!.Count >= MaxRetainedEventsPerGroup)
                {
                    _eventTimestamps.Dequeue();
                }

                _eventTimestamps.Enqueue(timestamp, timestamp);
            }

            /// <summary>Evicts events older than <paramref name="windowStart"/> in amortized O(log N) per event.</summary>
            public void EvictBefore(DateTimeOffset windowStart)
            {
                if (_isValueCount)
                {
                    while (_valueQueue!.TryPeek(out var item, out DateTimeOffset ts) && ts < windowStart)
                    {
                        _valueQueue.Dequeue();
                        if (_latestValueTimestamps!.TryGetValue(item.Value, out DateTimeOffset currentTs) && currentTs == item.Timestamp)
                        {
                            _latestValueTimestamps.Remove(item.Value);
                        }
                    }

                    return;
                }

                while (_eventTimestamps!.TryPeek(out _, out DateTimeOffset ts) && ts < windowStart)
                {
                    _eventTimestamps.Dequeue();
                }
            }
        }
    }
}
