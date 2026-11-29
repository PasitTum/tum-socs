// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Log.Core.Models.Ebpf;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// REST API controller for kernel eBPF filesystem hook tracing,
/// binary integrity baseline verification, and tampering alert management.
/// All endpoints require authentication (Sourcery CR-01).
/// </summary>
[Authorize]
[ApiController]
[Route("api/ebpf/files")]
public class FileTracingController : ControllerBase
{
    private readonly IEbpfFileTracingService _tracingService;

    public FileTracingController(IEbpfFileTracingService tracingService)
    {
        _tracingService = tracingService;
    }

    /// <summary>
    /// Gets overall operational statistics of the passive filesystem trace analyzer.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("status")]
    public ActionResult<EbpfFileStatusResponse> GetStatus()
    {
        var stats = _tracingService.GetMonitorStatistics();
        return Ok(new EbpfFileStatusResponse
        {
            Engine = "TUM-FIM",
            Version = typeof(FileTracingController).Assembly.GetName().Version?.ToString(3) ?? "2.0.0",
            Status = "Standby",
            Mode = "PassiveTraceAnalyzer",
            Statistics = stats
        });
    }

    /// <summary>
    /// Ingests a raw eBPF filesystem tracepoint event.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("event")]
    public IActionResult IngestTrace([FromBody] EbpfFileTraceRaw rawTrace)
    {
        if (rawTrace == null || string.IsNullOrWhiteSpace(rawTrace.FilePath))
        {
            return BadRequest(new { error = "Valid FilePath is required." });
        }

        var result = _tracingService.IngestTrace(rawTrace);
        if (result == null)
        {
            return BadRequest(new { error = "Unable to process tracepoint event." });
        }

        return Ok(result);
    }

    /// <summary>
    /// Gets recent binary tampering and suspicious filesystem alerts.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("tampering-alerts")]
    public ActionResult<TamperingAlertsResponse> GetTamperingAlerts([FromQuery] int limit = 50)
    {
        var alerts = _tracingService.GetRecentAlerts(Math.Min(100, Math.Max(1, limit)));
        return Ok(new TamperingAlertsResponse
        {
            Total = alerts.Count,
            Alerts = alerts
        });
    }

    /// <summary>
    /// Registers or updates the expected cryptographic baseline SHA-256 for a binary.
    /// </summary>
    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("baseline")]
    public ActionResult<RegisterBaselineResponse> RegisterBaseline([FromBody] RegisterBaselineRequest request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.FilePath) || string.IsNullOrWhiteSpace(request.ExpectedSha256))
        {
            return BadRequest(new { error = "FilePath and ExpectedSha256 are required." });
        }

        _tracingService.RegisterBaseline(request.FilePath, request.ExpectedSha256);
        return Ok(new RegisterBaselineResponse
        {
            Message = "Baseline successfully registered.",
            FilePath = request.FilePath,
            ExpectedSha256 = request.ExpectedSha256.ToLowerInvariant()
        });
    }
}

public class EbpfFileStatusResponse
{
    public string Engine { get; set; } = "TUM-FIM";
    public string Version { get; set; } = "2.0.0";
    public string Status { get; set; } = "Standby";
    public string Mode { get; set; } = "PassiveTraceAnalyzer";
    public EbpfFileMonitorStats? Statistics { get; set; }
}

public class TamperingAlertsResponse
{
    public int Total { get; set; }
    public IReadOnlyList<EbpfFileEvent> Alerts { get; set; } = Array.Empty<EbpfFileEvent>();
}

public class RegisterBaselineRequest
{
    public string FilePath { get; set; } = string.Empty;
    public string ExpectedSha256 { get; set; } = string.Empty;
}

public class RegisterBaselineResponse
{
    public string Message { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string ExpectedSha256 { get; set; } = string.Empty;
}
