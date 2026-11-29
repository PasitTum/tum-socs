// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Audit;

namespace Tum.Siem.Application.Ports.Audit;

/// <summary>
/// Records, integrity-chains, and queries web operator / API audit events across the SIEM console.
/// Mirrors security-critical mutations and authorization failures into the WORM Merkle ledger.
/// </summary>
public interface IWebAuditService
{
    /// <summary>
    /// Appends a single web activity event to the hash-chained durable JSONL audit ledger
    /// and forwards critical security events to WORM storage when appropriate.
    /// </summary>
    Task<WebAuditEventRecord> RecordAsync(WebAuditEventRecord entry, CancellationToken cancellationToken = default);

    /// <summary>
    /// Queries persisted web audit records in reverse chronological order with filtering and KPI stats.
    /// </summary>
    WebAuditQueryResponse Query(WebAuditQueryFilter filter);

    /// <summary>
    /// Exports filtered web audit records as UTF-8 CSV or JSON bytes.
    /// </summary>
    byte[] Export(WebAuditQueryFilter filter, string format);
}
