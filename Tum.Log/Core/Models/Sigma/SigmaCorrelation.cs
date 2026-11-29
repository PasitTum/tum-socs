// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>Sigma correlation types supported by the streaming engine.</summary>
    public enum SigmaCorrelationType
    {
        /// <summary>Number of matching events in the timespan (per group).</summary>
        EventCount,

        /// <summary>Number of distinct values of <see cref="SigmaCorrelation.Field"/> in the timespan (per group).</summary>
        ValueCount,

        /// <summary>Every referenced rule matched within the timespan, in any order (per group).</summary>
        Temporal,

        /// <summary>Every referenced rule matched within the timespan, in the referenced order (per group).</summary>
        TemporalOrdered
    }

    /// <summary>
    /// Threshold of a correlation (<c>condition:</c> block). Bounds combine with AND, e.g.
    /// <c>gte: 5</c> plus <c>lt: 100</c>. A lower bound (gt, gte or eq) is required: the engine evaluates as
    /// events arrive, so "fewer than N" alone (absence of events) cannot be detected.
    /// </summary>
    public sealed class SigmaCorrelationCondition
    {
        public long? Gt { get; set; }
        public long? Gte { get; set; }
        public long? Lt { get; set; }
        public long? Lte { get; set; }
        public long? Eq { get; set; }

        public bool HasLowerBound => Gt.HasValue || Gte.HasValue || Eq.HasValue;

        public bool IsSatisfiedBy(long value) =>
            (!Gt.HasValue || value > Gt.Value) &&
            (!Gte.HasValue || value >= Gte.Value) &&
            (!Lt.HasValue || value < Lt.Value) &&
            (!Lte.HasValue || value <= Lte.Value) &&
            (!Eq.HasValue || value == Eq.Value);

        public override string ToString()
        {
            var parts = new List<string>();
            if (Gt.HasValue) parts.Add($"> {Gt}");
            if (Gte.HasValue) parts.Add($">= {Gte}");
            if (Eq.HasValue) parts.Add($"== {Eq}");
            if (Lt.HasValue) parts.Add($"< {Lt}");
            if (Lte.HasValue) parts.Add($"<= {Lte}");
            return string.Join(" and ", parts);
        }
    }

    /// <summary>
    /// A Sigma correlation rule (<c>correlation:</c> block, Sigma specification v2): aggregates matches of the
    /// referenced rules over a sliding <see cref="Timespan"/>, per <see cref="GroupBy"/> key.
    /// </summary>
    public sealed class SigmaCorrelation
    {
        public SigmaCorrelationType Type { get; set; } = SigmaCorrelationType.EventCount;

        /// <summary>Referenced rules, by <see cref="SigmaRule.Id"/> or <see cref="SigmaRule.Name"/>.</summary>
        public List<string> Rules { get; set; } = new();

        /// <summary>Fields whose values form the aggregation key (empty: one global group).</summary>
        public List<string> GroupBy { get; set; } = new();

        public TimeSpan Timespan { get; set; }

        /// <summary>Field whose distinct values are counted (<see cref="SigmaCorrelationType.ValueCount"/> only).</summary>
        public string? Field { get; set; }

        public SigmaCorrelationCondition Condition { get; set; } = new();

        /// <summary>
        /// Whether the referenced rules still produce their own matches. Sigma's default is <c>false</c>:
        /// only the correlation is reported.
        /// </summary>
        public bool Generate { get; set; }
    }
}
