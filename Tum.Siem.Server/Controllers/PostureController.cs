// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Security Configuration Assessment (SCA) posture and OSV.dev CVE vulnerability correlation API.
/// </summary>
[Authorize]
[ApiController]
[Route("api/posture")]
[Produces("application/json")]
public sealed class PostureController : ControllerBase
{
    private readonly IPostureAndCveService _postureAndCveService;

    public PostureController(IPostureAndCveService postureAndCveService)
    {
        _postureAndCveService = postureAndCveService ?? throw new ArgumentNullException(nameof(postureAndCveService));
    }

    /// <summary>
    /// Evaluates live Security Configuration Assessment (SCA) baseline controls against runtime
    /// SIEM options, signing key configuration, storage directory writability, and operational bounds.
    /// </summary>
    [Authorize(Policy = SiemPermissions.PostureRead)]
    [HttpGet("sca")]
    [ProducesResponseType(typeof(ScaBaselineReport), StatusCodes.Status200OK)]
    public IActionResult GetScaBaseline()
    {
        var report = _postureAndCveService.EvaluateScaBaseline();
        return Ok(report);
    }

    /// <summary>
    /// Correlates a batch of software package coordinates (max 100) against the live OSV.dev batch API.
    /// Fails closed with HTTP 503 (OSV_UNAVAILABLE) if OSV.dev is unreachable or returns an error.
    /// </summary>
    [Authorize(Policy = SiemPermissions.PostureScan)]
    [HttpPost("cve/scan")]
    [ProducesResponseType(typeof(CveScanResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> ScanPackagesForCves(
        [FromBody] CveScanRequest? request,
        CancellationToken cancellationToken)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid CVE Scan Request",
                Detail = "Request body containing a non-empty 'packages' list is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        try
        {
            var result = await _postureAndCveService.ScanPackagesForCvesAsync(request, cancellationToken);
            return Ok(result);
        }
        catch (CveScanValidationException ex)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid CVE Scan Request",
                Detail = ex.Message,
                Status = StatusCodes.Status400BadRequest
            });
        }
        catch (OsvUpstreamUnavailableException ex)
        {
            var problem = new ProblemDetails
            {
                Title = "OSV.dev Vulnerability Service Unavailable",
                Detail = ex.Message,
                Status = StatusCodes.Status503ServiceUnavailable
            };
            problem.Extensions["errorCode"] = ex.ErrorCode;

            return StatusCode(StatusCodes.Status503ServiceUnavailable, problem);
        }
    }
}
