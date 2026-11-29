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

/// <summary>
/// Wave C multi-framework regulatory compliance evaluation API
/// covering PCI DSS v4.0, GDPR, HIPAA, NIST SP 800-53, and AICPA SOC 2 TSC.
/// </summary>
[Authorize]
[ApiController]
[Route("api/compliance/frameworks")]
[Produces("application/json")]
public sealed class ComplianceFrameworksController : ControllerBase
{
    private readonly IComplianceFrameworksService _service;

    public ComplianceFrameworksController(IComplianceFrameworksService service)
    {
        _service = service ?? throw new ArgumentNullException(nameof(service));
    }

    [Authorize(Policy = SiemPermissions.ComplianceRead)]
    [HttpGet]
    [ProducesResponseType(typeof(MultiFrameworkComplianceResponse), StatusCodes.Status200OK)]
    public async Task<ActionResult<MultiFrameworkComplianceResponse>> EvaluateAll(CancellationToken cancellationToken = default)
    {
        return Ok(await _service.EvaluateAllAsync(cancellationToken).ConfigureAwait(false));
    }
}
