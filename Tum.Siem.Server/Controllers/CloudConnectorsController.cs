// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Wave C Docker &amp; Cloud Audit Integrations API supporting Docker Engine,
/// GitHub Audit, Microsoft Graph Security, AWS CloudTrail, and Google Cloud Logging.
/// </summary>
[Authorize]
[ApiController]
[Route("api/integrations/connectors")]
[Produces("application/json")]
public sealed class CloudConnectorsController : ControllerBase
{
    private readonly ICloudConnectorsService _service;

    public CloudConnectorsController(ICloudConnectorsService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
    }

    [Authorize(Policy = SiemPermissions.IntegrationsRead)]
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<CloudConnectorDto>), StatusCodes.Status200OK)]
    public ActionResult<IReadOnlyList<CloudConnectorDto>> GetConnectors()
    {
        return Ok(_service.GetConnectors());
    }

    [Authorize(Policy = SiemPermissions.IntegrationsOperate)]
    [HttpPut("{connectorId}")]
    public IActionResult UpdateConnector(string connectorId, [FromBody] UpdateCloudConnectorRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Connector Payload", Status = 400 });
        }

        try
        {
            return Ok(_service.UpdateConnector(connectorId, request));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Connector Validation Error", Detail = ex.Message, Status = 400 });
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "SSRF / URL Validation Failed", Detail = ex.Message, Status = 400 });
        }
    }

    [Authorize(Policy = SiemPermissions.IntegrationsOperate)]
    [HttpPost("{connectorId}/test")]
    public async Task<IActionResult> TestConnector(string connectorId, CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await _service.TestConnectorAsync(connectorId, cancellationToken).ConfigureAwait(false);
            return result.Success ? Ok(result) : StatusCode(result.StatusCode >= 400 ? result.StatusCode : 503, result);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Connector", Detail = ex.Message, Status = 400 });
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "SSRF / URL Validation Failed", Detail = ex.Message, Status = 400 });
        }
    }

    [Authorize(Policy = SiemPermissions.IntegrationsOperate)]
    [HttpPost("{connectorId}/sync")]
    public async Task<IActionResult> SyncConnector(string connectorId, CancellationToken cancellationToken = default)
    {
        try
        {
            var result = await _service.SyncConnectorAsync(connectorId, cancellationToken).ConfigureAwait(false);
            return result.Success ? Ok(result) : StatusCode(result.StatusCode >= 400 ? result.StatusCode : 503, result);
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid Connector", Detail = ex.Message, Status = 400 });
        }
        catch (OidcFederationValidationException ex)
        {
            return BadRequest(new ProblemDetails { Title = "SSRF / URL Validation Failed", Detail = ex.Message, Status = 400 });
        }
    }
}
