// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Manages SSRF-protected Docker Engine and Cloud Audit Log connectors (GitHub, Microsoft Graph, AWS, GCP)
/// with fail-closed live connectivity probes and WORM ledger ingestion.
/// </summary>
public interface ICloudConnectorsService
{
    IReadOnlyList<CloudConnectorDto> GetConnectors();

    CloudConnectorDto UpdateConnector(string connectorId, UpdateCloudConnectorRequest request);

    Task<CloudConnectorSyncResult> TestConnectorAsync(string connectorId, CancellationToken cancellationToken = default);

    Task<CloudConnectorSyncResult> SyncConnectorAsync(string connectorId, CancellationToken cancellationToken = default);
}
