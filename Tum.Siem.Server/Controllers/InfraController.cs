// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class InfraController : ControllerBase
{
    private readonly IHostTelemetryService _telemetry;
    private readonly IInfraOrchestratorService _orchestrator;

    public InfraController(
        IHostTelemetryService telemetry,
        IInfraOrchestratorService orchestrator)
    {
        _telemetry = telemetry ?? throw new ArgumentNullException(nameof(telemetry));
        _orchestrator = orchestrator ?? throw new ArgumentNullException(nameof(orchestrator));
    }

    /// <summary>
    /// Retrieves live OS performance metrics (CPU, RAM, Disk IOPS, TCP Sockets) across the cluster fleet (Zabbix-like).
    /// </summary>
    [Authorize(Policy = SiemPermissions.DeploymentRead)]
    [HttpGet("nodes")]
    [ProducesResponseType(typeof(IReadOnlyList<HostNodeMetrics>), StatusCodes.Status200OK)]
    public IActionResult GetNodes()
    {
        var nodes = _telemetry.GetAllNodes();
        return Ok(nodes);
    }

    /// <summary>
    /// Registers or heartbeats an external host node or sensor collector.
    /// </summary>
    [Authorize(Policy = SiemPermissions.InfraOperate)]
    [HttpPost("nodes/register")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public IActionResult RegisterNode([FromBody] HostNodeMetrics node)
    {
        if (node == null) return BadRequest("Node metrics payload cannot be null.");
        _telemetry.RegisterOrUpdateNode(node);
        return Ok(new { registered = true, nodeId = node.NodeId });
    }

    /// <summary>
    /// Dispatches scaling commands across Kubernetes API, AWS EC2, or VM fleets.
    /// </summary>
    [Authorize(Policy = SiemPermissions.InfraOperate)]
    [HttpPost("orchestrate/scale")]
    [ProducesResponseType(typeof(CloudScaleResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> Scale([FromBody] CloudScaleRequest? request, CancellationToken cancellationToken)
    {
        request ??= new CloudScaleRequest();
        var result = await _orchestrator.ScaleAsync(request, cancellationToken);
        return Ok(result);
    }

    /// <summary>
    /// Executes an allowlisted host diagnostic action under Sovereign Sentinel safety guardrails.
    /// </summary>
    [Authorize(Policy = SiemPermissions.InfraOperate)]
    [HttpPost("orchestrate/command")]
    [ProducesResponseType(typeof(HostCommandResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> ExecuteCommand([FromBody] HostCommandRequest? request, CancellationToken cancellationToken)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Command))
        {
            return BadRequest("Command request cannot be empty.");
        }

        var result = await _orchestrator.ExecuteHostCommandAsync(request, cancellationToken);
        return Ok(result);
    }
}
