// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Wazuh-parity endpoint depth controller covering OS IT Hygiene inventories, FIM snapshots,
/// Explore Agent details, automated OSV.dev fleet CVE scanning, Agent Groups, and Deploy Wizard.
/// </summary>
[Authorize]
[ApiController]
[Produces("application/json")]
public sealed class EndpointDepthController : ControllerBase
{
    private readonly IAgentFleetService _agentFleet;
    private readonly IEndpointDepthService _depthService;

    public EndpointDepthController(
        IAgentFleetService agentFleet,
        IEndpointDepthService depthService)
    {
        _agentFleet = agentFleet ?? throw new ArgumentNullException(nameof(agentFleet));
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
    }

    [AllowAnonymous]
    [HttpPost("/api/agents/{agentId}/inventory")]
    public IActionResult IngestInventory(string agentId, [FromBody] AgentInventoryReportRequest? request)
    {
        var agent = AuthenticateAgent(agentId, out IActionResult? errorResult);
        if (errorResult != null || agent == null)
        {
            return errorResult!;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Inventory Payload",
                Detail = "A JSON inventory report payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(_depthService.SaveInventory(agent.AgentId, agent.Hostname, request));
    }

    [AllowAnonymous]
    [HttpPost("/api/agents/{agentId}/fim-snapshot")]
    public IActionResult IngestFimSnapshot(string agentId, [FromBody] AgentFimSnapshotRequest? request)
    {
        var agent = AuthenticateAgent(agentId, out IActionResult? errorResult);
        if (errorResult != null || agent == null)
        {
            return errorResult!;
        }

        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid FIM Snapshot Payload",
                Detail = "A JSON FIM snapshot payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(_depthService.SaveFimSnapshot(agent.AgentId, request));
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/inventory")]
    public IActionResult GetInventory(string agentId)
    {
        var snapshot = _depthService.GetInventory(agentId);
        return snapshot == null
            ? NotFound(new ProblemDetails { Title = "Agent Inventory Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(snapshot);
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/fim-inventory")]
    public IActionResult GetFimInventory(string agentId)
    {
        var snapshot = _depthService.GetFimSnapshot(agentId);
        return snapshot == null
            ? NotFound(new ProblemDetails { Title = "Agent FIM Snapshot Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(snapshot);
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agents/{agentId}/detail")]
    public async Task<IActionResult> GetAgentDetail(string agentId, CancellationToken cancellationToken = default)
    {
        var detail = await _depthService.GetAgentDetailAsync(agentId, cancellationToken).ConfigureAwait(false);
        return detail == null
            ? NotFound(new ProblemDetails { Title = "Agent Not Found", Status = StatusCodes.Status404NotFound })
            : Ok(detail);
    }

    [Authorize(Policy = SiemPermissions.PostureScan)]
    [HttpPost("/api/agents/{agentId}/vulnerabilities/scan")]
    public async Task<IActionResult> ScanAgentVulnerabilities(string agentId, CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await _depthService.ScanAgentVulnerabilitiesAsync(agentId, cancellationToken).ConfigureAwait(false);
            return result == null
                ? NotFound(new ProblemDetails { Title = "Agent Not Found", Status = StatusCodes.Status404NotFound })
                : Ok(result);
        }
        catch (InvalidOperationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Agent Inventory Required",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (OsvUpstreamUnavailableException ex)
        {
            return StatusCode(StatusCodes.Status503ServiceUnavailable, new ProblemDetails
            {
                Title = "Upstream OSV.dev Feed Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable,
                Extensions = { ["errorCode"] = ex.ErrorCode }
            });
        }
    }

    [Authorize(Policy = SiemPermissions.PostureRead)]
    [HttpGet("/api/vulnerabilities/fleet")]
    public IActionResult GetFleetVulnerabilities()
    {
        return Ok(_depthService.GetFleetVulnerabilitySummary());
    }

    [Authorize(Policy = SiemPermissions.PostureRead)]
    [HttpGet("/api/posture/shadow-ai")]
    public IActionResult GetFleetShadowAi()
    {
        return Ok(_depthService.GetFleetShadowAiSummary());
    }

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("/api/agent-groups")]
    public IActionResult GetGroups()
    {
        return Ok(_depthService.GetGroups());
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("/api/agent-groups")]
    public IActionResult CreateGroup([FromBody] UpsertAgentGroupRequest? request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Name))
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Agent Group", Detail = "Group name is required.", Status = 400 });
        }

        try
        {
            var created = _depthService.CreateGroup(request);
            return Created($"/api/agent-groups/{created.GroupId}", created);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Group Name", Detail = ex.Message, Status = 400 });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Duplicate Agent Group", Detail = ex.Message, Status = 409 });
        }
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPut("/api/agent-groups/{groupId}")]
    public IActionResult UpdateGroup(string groupId, [FromBody] UpsertAgentGroupRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Agent Group Payload", Status = 400 });
        }

        var updated = _depthService.UpdateGroup(groupId, request);
        return updated == null
            ? NotFound(new ProblemDetails { Title = "Agent Group Not Found", Status = 404 })
            : Ok(updated);
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpDelete("/api/agent-groups/{groupId}")]
    public IActionResult DeleteGroup(string groupId)
    {
        if (_depthService.DeleteGroup(groupId, out string? reason))
        {
            return Ok(new { deleted = true, groupId });
        }

        if (!string.IsNullOrEmpty(reason))
        {
            return BadRequest(new ProblemDetails { Title = "Cannot Delete System Group", Detail = reason, Status = 400 });
        }

        return NotFound(new ProblemDetails { Title = "Agent Group Not Found", Status = 404 });
    }

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpGet("/api/agents/deploy-wizard")]
    public IActionResult GetDeployWizard(
        [FromQuery] string os = "linux",
        [FromQuery] string? serverUrl = null,
        [FromQuery] string? group = "default")
    {
        string resolvedServer = !string.IsNullOrWhiteSpace(serverUrl)
            ? serverUrl
            : (Request?.Host.HasValue == true ? $"{Request.Scheme}://{Request.Host}" : "https://localhost:5001");

        return Ok(_depthService.BuildDeployWizard(os, resolvedServer, group));
    }

    private AgentSummaryDto? AuthenticateAgent(string agentId, out IActionResult? errorResult)
    {
        string? agentToken = Request?.Headers[AgentsController.AgentTokenHeaderName].FirstOrDefault();
        if (string.IsNullOrWhiteSpace(agentToken))
        {
            errorResult = Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Required",
                Detail = $"Missing required '{AgentsController.AgentTokenHeaderName}' header.",
                Status = StatusCodes.Status401Unauthorized
            });
            return null;
        }

        var agent = _agentFleet.RecordHeartbeat(agentId, agentToken, new AgentHeartbeatRequest());
        if (agent == null)
        {
            errorResult = Unauthorized(new ProblemDetails
            {
                Title = "Agent Authentication Failed",
                Detail = "Invalid agent identifier or X-Agent-Token.",
                Status = StatusCodes.Status401Unauthorized
            });
            return null;
        }

        errorResult = null;
        return agent;
    }
}
