// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Audit;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Digital receipt ledger API — requires authentication on all endpoints.
/// Addresses Sourcery CR-01 finding: untrusted callers could submit forged receipt data.
/// </summary>
[Authorize]
[ApiController]
[Route("api/v1/receipts")]
public class ReceiptsController : ControllerBase
{
    private readonly IDigitalReceiptService _receiptService;

    public ReceiptsController(IDigitalReceiptService receiptService)
    {
        _receiptService = receiptService;
    }

    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("record")]
    public async Task<IActionResult> RecordReceipt([FromBody] ReceiptSubmissionRequest request, CancellationToken ct)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.ReceiptId))
        {
            return BadRequest(new { error = "ReceiptId is required." });
        }

        try
        {
            var entry = await _receiptService.RecordReceiptAsync(request, ct);
            return CreatedAtAction(nameof(GetReceipt), new { id = entry.ReceiptId }, entry);
        }
        catch (NotSupportedException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        catch (CryptographicException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new { error = ex.Message });
        }
    }

    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpPost("verify")]
    public async Task<IActionResult> VerifyReceipt([FromBody] ReceiptVerificationRequest request, CancellationToken ct)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.ReceiptId))
        {
            return BadRequest(new { error = "ReceiptId is required." });
        }

        var response = await _receiptService.VerifyReceiptAsync(request, ct);
        return Ok(response);
    }

    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("{id}")]
    public async Task<IActionResult> GetReceipt(string id, CancellationToken ct)
    {
        var entry = await _receiptService.GetReceiptAsync(id, ct);
        if (entry == null)
        {
            return NotFound(new { error = $"Receipt {id} not found." });
        }

        return Ok(entry);
    }

    /// <summary>
    /// Returns merkle root and ledger count from a single atomic snapshot — no root/count race.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("root")]
    public IActionResult GetLedgerRoot()
    {
        var (merkleRoot, totalReceipts) = _receiptService.GetLedgerSnapshot();
        return Ok(new
        {
            merkleRoot,
            totalReceipts,
            signatureAlgorithm = DigitalReceiptService.SupportedSignatureAlgorithm,
            chainAlgorithm = "SHA-256"
        });
    }
}
