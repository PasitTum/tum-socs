// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Contracts.Ingestion;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Pipeline orchestrator for ingesting, validating, threat-evaluating, and alerting on events.
/// </summary>
public interface IEventIngestionPipeline
{
    /// <summary>
    /// Processes an incoming log entry through PII masking, Sigma correlation, risk scoring, and alert dispatch.
    /// </summary>
    Task<IngestLogResponse> IngestAsync(TumLogEntry entry, CancellationToken cancellationToken = default);
}
