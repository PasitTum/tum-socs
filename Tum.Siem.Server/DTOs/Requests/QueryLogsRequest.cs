// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Server.DTOs.Requests;

/// <summary>
/// Query parameters for event log exploration.
/// </summary>
public sealed class QueryLogsRequest
{
    /// <summary>
    /// Lucene or SQL-style search term (e.g. 'Status=404', 'ClientIp=192.168.1.*', or wildcard '*').
    /// </summary>
    public string Query { get; set; } = "*";

    /// <summary>
    /// Maximum number of records to return.
    /// </summary>
    public int Limit { get; set; } = 100;

    /// <summary>
    /// Offset for pagination.
    /// </summary>
    public int Offset { get; set; } = 0;

    /// <summary>
    /// Start of the time window (UTC). When omitted the server searches the last 24 hours, so a query is never an
    /// unbounded scan of the whole store.
    /// </summary>
    public DateTimeOffset? FromUtc { get; set; }

    /// <summary>End of the time window (UTC). Omitted means "now".</summary>
    public DateTimeOffset? ToUtc { get; set; }
}
