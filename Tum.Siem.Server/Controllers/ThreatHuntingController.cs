// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Wave B Wazuh-parity controller serving Threat Hunting analytics,
/// MITRE ATT&amp;CK 14-tactic Matrix coverage, and Malware/Process Anomaly detection.
/// </summary>
[Authorize]
[ApiController]
[Produces("application/json")]
public sealed class ThreatHuntingController : ControllerBase
{
    private readonly IThreatHuntingService _service;

    public ThreatHuntingController(IThreatHuntingService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
    }

    [Authorize(Policy = SiemPermissions.RadarRead)]
    [HttpGet("/api/threat-hunting/summary")]
    [ProducesResponseType(typeof(ThreatHuntingSummaryResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<ThreatHuntingSummaryResponse>> GetThreatHuntingSummary(
        [FromQuery] string? q = null,
        [FromQuery] string? severity = null,
        [FromQuery] string? technique = null,
        [FromQuery] string? agent = null,
        [FromQuery] int limit = 100,
        CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetThreatHuntingSummaryAsync(q, severity, technique, agent, limit, cancellationToken)
            .ConfigureAwait(false));
    }

    [Authorize(Policy = SiemPermissions.RulesRead)]
    [HttpGet("/api/mitre/matrix")]
    [ProducesResponseType(typeof(MitreMatrixResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<MitreMatrixResponse>> GetMitreMatrix(CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetMitreMatrixAsync(cancellationToken).ConfigureAwait(false));
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/malware/summary")]
    [ProducesResponseType(typeof(MalwareDetectionSummaryResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<MalwareDetectionSummaryResponse>> GetMalwareSummary(
        [FromQuery] int limit = 100,
        CancellationToken cancellationToken = default)
    {
        return Ok(await _service.GetMalwareSummaryAsync(limit, cancellationToken).ConfigureAwait(false));
    }
}
