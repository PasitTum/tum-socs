// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Server.DTOs.Requests;

namespace Tum.Siem.Server.Controllers;

[Authorize]
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class LogsController : ControllerBase
{
    private readonly IEventIngestionPipeline _pipeline;
    private readonly ITamperProofLogStorage _storage;
    private readonly ILogQueryStore _queryStore;

    /// <summary>Time window searched when a log query gives no <c>fromUtc</c>.</summary>
    public static readonly TimeSpan DefaultQueryWindow = TimeSpan.FromHours(24);

    public LogsController(
        IEventIngestionPipeline pipeline,
        ITamperProofLogStorage storage,
        ILogQueryStore queryStore)
    {
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _queryStore = queryStore ?? throw new ArgumentNullException(nameof(queryStore));
    }

    /// <summary>
    /// Ingests a raw security telemetry event through WORM chaining, PII sanitization, and Sigma correlation.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsIngest)]
    [HttpPost("ingest")]
    [ProducesResponseType(typeof(IngestLogResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Ingest([FromBody] TumLogEntry? entry, CancellationToken cancellationToken)
    {
        if (entry == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Payload",
                Detail = "Log entry payload cannot be null.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var result = await _pipeline.IngestAsync(entry, cancellationToken);
        return Ok(result);
    }

    /// <summary>
    /// Executes a Lucene-style query. Runs in ClickHouse over the full history when the columnar store
    /// is configured; otherwise over the recent in-memory ledger window. <c>backend</c> in the result says which.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("query")]
    [ProducesResponseType(typeof(EventQueryResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status503ServiceUnavailable)]
    public async Task<IActionResult> Query([FromQuery] QueryLogsRequest request, CancellationToken cancellationToken = default)
    {
        request ??= new QueryLogsRequest();

        // Always bounded on both ends: default end is now, default start is one window before the end.
        DateTimeOffset to = (request.ToUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();   // one time basis for checks and maths
        if (request.FromUtc is null && to - DateTimeOffset.MinValue < DefaultQueryWindow)
        {
            return InvalidTimeRange("toUtc is too early to apply the default search window; pass fromUtc.");
        }

        DateTimeOffset from = request.FromUtc ?? to - DefaultQueryWindow;
        if (from > to)
        {
            return InvalidTimeRange("fromUtc must be earlier than or equal to toUtc (default: now).");
        }

        var queryRequest = new EventQueryRequest
        {
            Query = string.IsNullOrWhiteSpace(request.Query) ? "*" : request.Query,
            Limit = request.Limit > 0 ? request.Limit : 100,
            Offset = Math.Max(0, request.Offset),
            FromUtc = from,
            ToUtc = to
        };

        var result = await _queryStore.QueryAsync(queryRequest, cancellationToken);
        return Ok(result);
    }

    private BadRequestObjectResult InvalidTimeRange(string detail) => BadRequest(new ProblemDetails
    {
        Title = "Invalid Time Range",
        Detail = detail,
        Status = StatusCodes.Status400BadRequest
    });

    /// <summary>
    /// Stream of recent tamper-evident logs for real-time console feeds.
    /// </summary>
    [Authorize(Policy = SiemPermissions.LogsRead)]
    [HttpGet("live")]
    [HttpGet("/api/events/live")]
    [ProducesResponseType(typeof(IReadOnlyList<TumLogEntry>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetLiveFeed([FromQuery] int limit = 30)
    {
        int cappedLimit = Math.Clamp(limit, 1, 200);
        var entries = await _storage.GetRecentEntriesAsync(cappedLimit);
        return Ok(entries);
    }
}
