// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Core.Models.Query
{
    /// <summary>
    /// Search query outcome containing matched events and execution diagnostics.
    /// </summary>
    public class EventQueryResult
    {
        /// <summary>
        /// Gets or sets the original query string evaluated.
        /// </summary>
        public string QueryExecuted { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets the total number of entries evaluated during search, or <c>null</c> when the store
        /// did not report it. Not the same as <see cref="TotalMatched"/>.
        /// </summary>
        public long? TotalScanned { get; set; }

        /// <summary>
        /// Gets or sets the count of matching entries before pagination limits.
        /// </summary>
        public long TotalMatched { get; set; }

        /// <summary>
        /// Gets or sets the execution duration of the query in milliseconds.
        /// </summary>
        public double ExecutionDurationMs { get; set; }

        /// <summary>
        /// Gets or sets the paginated list of matching log entries.
        /// </summary>
        public List<TumLogEntry> Items { get; set; } = new List<TumLogEntry>();

        /// <summary>
        /// Gets or sets the translated SQL WHERE clause representation for columnar database offloading.
        /// </summary>
        public string TranslatedSqlWhere { get; set; } = string.Empty;

        /// <summary>
        /// Gets or sets which store answered the query (see <see cref="LogQueryBackends"/>), so callers
        /// can tell a full-history search from a search over the recent in-memory window.
        /// </summary>
        public string Backend { get; set; } = string.Empty;
    }

    /// <summary>
    /// Values of <see cref="EventQueryResult.Backend"/>.
    /// </summary>
    public static class LogQueryBackends
    {
        /// <summary>Full history in the ClickHouse columnar store.</summary>
        public const string ClickHouse = "ClickHouse";

        /// <summary>Only the most recent entries held in memory by the WORM ledger.</summary>
        public const string InMemoryRecent = "InMemoryRecent";
    }
}
