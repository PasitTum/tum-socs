// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Dedicated Wazuh-parity File Integrity Monitoring (FIM) module API exposing unified
/// real-time FIM alerts from WORM storage, passive eBPF file alerts, and per-agent SHA-256 baselines.
/// </summary>
[ApiController]
[Route("api/fim")]
[Authorize(Policy = SiemPermissions.AgentsRead)]
[Produces("application/json")]
public sealed class FimController : ControllerBase
{
    private readonly IEndpointDepthService _depthService;

    public FimController(IEndpointDepthService depthService)
    {
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
    }

    [HttpGet("summary")]
    [ProducesResponseType(typeof(FimModuleSummaryResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<FimModuleSummaryResponse>> GetSummary(
        [FromQuery] int eventLimit = 100,
        [FromQuery] int fileLimit = 200,
        CancellationToken cancellationToken = default)
    {
        return Ok(await _depthService.GetFimSummaryAsync(eventLimit, fileLimit, cancellationToken).ConfigureAwait(false));
    }
}
