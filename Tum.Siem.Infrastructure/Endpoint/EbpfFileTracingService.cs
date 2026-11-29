// Copyright (c) 2026 TUM Trust Security
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton
// SPDX-License-Identifier: AGPL-3.0-or-later
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text;
using Microsoft.Extensions.Logging;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models.Ebpf;
using Tum.Siem.Application.Ports.Endpoint;

using Tum.Trust.Security.Infrastructure.Logging;
namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Passive trace analyzer service connecting the in-process file trace monitor
/// with OpenSIEM Server and REST API endpoints (PassiveTraceAnalyzer; no live kernel eBPF probe attached).
/// </summary>
public class EbpfFileTracingService : IEbpfFileTracingService
{
    private readonly IEbpfFileHookMonitor _hookMonitor;
    private readonly ILogger<EbpfFileTracingService> _logger;

    public EbpfFileTracingService(
        IEbpfFileHookMonitor hookMonitor,
        ILogger<EbpfFileTracingService> logger)
    {
        _hookMonitor = hookMonitor;
        _logger = logger;
    }

    /// <inheritdoc />
    public EbpfFileMonitorStats GetMonitorStatistics()
    {
        return _hookMonitor.GetStatistics();
    }

    /// <inheritdoc />
    public EbpfFileEvent? IngestTrace(EbpfFileTraceRaw rawTrace)
    {
        var ev = _hookMonitor.IngestFileSyscall(rawTrace);
        if (ev != null && ev.IsTampering)
        {
            _logger.LogWarning("[eBPF FIM] Security Threat Intercepted: {Details}", LogText.Sanitize(ev.ThreatDetails));
        }
        return ev;
    }

    /// <inheritdoc />
    public void RegisterBaseline(string filePath, string expectedSha256)
    {
        _hookMonitor.RegisterBinaryBaseline(filePath, expectedSha256);
        _logger.LogInformation("[eBPF FIM] Baseline registered for {Path}: {Hash}", LogText.Sanitize(filePath), LogText.Sanitize(expectedSha256));
    }

    /// <inheritdoc />
    public IReadOnlyList<EbpfFileEvent> GetRecentAlerts(int limit = 50)
    {
        return _hookMonitor.GetRecentTamperingAlerts(limit);
    }
}
