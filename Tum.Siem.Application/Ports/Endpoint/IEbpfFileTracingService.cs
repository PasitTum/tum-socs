// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Log.Core.Models.Ebpf;

namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>
/// Service interface for coordinating kernel eBPF file system hook monitoring,
/// baseline management, and binary tampering simulations in Tum.Siem.Server.
/// </summary>
public interface IEbpfFileTracingService
{
    /// <summary>
    /// Gets overall monitoring status, metrics, and active baseline counts.
    /// </summary>
    EbpfFileMonitorStats GetMonitorStatistics();

    /// <summary>
    /// Ingests a file system hook trace event into the monitor.
    /// </summary>
    EbpfFileEvent? IngestTrace(EbpfFileTraceRaw rawTrace);

    /// <summary>
    /// Registers or updates a binary's expected SHA-256 hash.
    /// </summary>
    void RegisterBaseline(string filePath, string expectedSha256);

    /// <summary>
    /// Retrieves recent detected tampering alerts.
    /// </summary>
    IReadOnlyList<EbpfFileEvent> GetRecentAlerts(int limit = 50);
}
