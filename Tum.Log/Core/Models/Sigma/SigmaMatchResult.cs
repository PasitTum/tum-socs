// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;

namespace Tum.Trust.Security.Core.Models.Sigma
{
    /// <summary>
    /// Represents the evaluation outcome when a log entry matches a Sigma rule.
    /// </summary>
    public class SigmaMatchResult
    {
        /// <summary>
        /// Gets or sets the ID of the matched rule.
        /// </summary>
        public string RuleId { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the title of the matched rule.
        /// </summary>
        public string RuleTitle { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the severity level of the matched rule.
        /// </summary>
        public SigmaRuleLevel Level { get; set; }

        /// <summary>
        /// Gets or sets the MITRE ATT&amp;CK techniques associated with this detection.
        /// </summary>
        public List<string> MitreTechniques { get; set; } = new List<string>();

        /// <summary>
        /// Gets or sets the matched log entry identifier.
        /// </summary>
        public string LogId { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the timestamp when the match occurred.
        /// </summary>
        public DateTimeOffset MatchedAtUtc { get; set; } = DateTimeOffset.UtcNow;

        /// <summary>
        /// Gets or sets whether this match comes from a correlation rule (an aggregate over several events);
        /// <see cref="LogId"/> is then the event that completed the threshold.
        /// </summary>
        public bool IsCorrelation { get; set; }

        /// <summary>
        /// Gets or sets the correlation group, e.g. <c>ClientIp=203.0.113.9</c> (correlation matches only).
        /// </summary>
        public string? GroupKey { get; set; }

        /// <summary>
        /// Gets or sets the aggregated value that met the condition: the event count, or the distinct value
        /// count for value_count (correlation matches only).
        /// </summary>
        public long? CorrelatedValue { get; set; }
    }
}
