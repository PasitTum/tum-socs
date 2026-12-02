// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>Cross-border residency: pre-flight destination check and the anonymized regional rollup (compliance:read).</summary>
[ApiController]
[Route("api/residency")]
[Produces("application/json")]
public sealed class ResidencyController : ControllerBase
{
    private readonly IResidencyGuardService _residency;

    public ResidencyController(IResidencyGuardService residency) => _residency = residency ?? throw new ArgumentNullException(nameof(residency));

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("check")]
    [ProducesResponseType(typeof(ResidencyCheckResponse), StatusCodes.Status200OK)]
    public IActionResult Check() => Ok(_residency.Check());

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet("rollup")]
    [ProducesResponseType(typeof(ResidencyRollupResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Rollup([FromQuery] int days = 7, CancellationToken cancellationToken = default)
    {
        try
        {
            return Ok(await _residency.BuildRollupAsync(days, cancellationToken));
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Rollup not anonymized", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
    }
}
