// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Server.DTOs.Responses;

namespace Tum.Siem.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public sealed class StatusController : ControllerBase
{
    private readonly ITamperProofLogStorage _storage;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _options;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly IWormIntegrityStatus? _integrity;

    public StatusController(
        ITamperProofLogStorage storage,
        ISigmaRuleEngine sigmaEngine,
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> options,
        IControlPlaneStore? controlPlaneStore = null,
        IWormIntegrityStatus? integrityMonitor = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _options = options?.Value ?? new SiemServerOptions();
        _controlPlaneStore = controlPlaneStore;
        // DI always supplies the shared cached monitor; it is only absent when the controller is built by hand.
        _integrity = integrityMonitor;
    }

    /// <summary>
    /// Checks the operational status, Merkle integrity seal, control-plane backend health, and active rule engine metrics.
    /// </summary>
    [AllowAnonymous]
    [HttpGet]
    [ProducesResponseType(typeof(SystemStatusResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetStatus(CancellationToken cancellationToken)
    {
        // Anonymous route: never a full ledger scan per request (CWE-400). Serve the cached verdict; the monitor
        // re-verifies in the background at most once per MaxAge, single-flight. Full on-demand verification
        // stays behind authentication (POST /api/compliance/worm/verify).
        var verdict = _integrity != null
            ? await _integrity.GetAsync()
            : new WormIntegritySnapshot(await _storage.VerifyChainIntegrityAsync(cancellationToken), DateTimeOffset.UtcNow); // hand-built controller (tests) only
        bool intact = verdict?.ChainIntact ?? false;
        var recent = await _storage.GetRecentEntriesAsync(1, cancellationToken);
        string lastHash = recent.Count > 0 ? recent[0].TamperProofHash : "GENESIS_LEGAL_SEAL";
        string merkleRoot = recent.Count > 0 ? recent[0].MerkleRoot : "GENESIS_MERKLE_ROOT";

        string controlPlaneBackend = ControlPlanePersistenceOptions.LocalJsonBackendName;
        bool controlPlaneHealthy = true;
        if (_controlPlaneStore != null)
        {
            controlPlaneBackend = _controlPlaneStore.BackendName;
            controlPlaneHealthy = await _controlPlaneStore.CheckHealthAsync(cancellationToken);
        }

        var response = new SystemStatusResponse
        {
            Engine = "TUM-OpenSIEM Sovereign Edition",
            Version = "2.0.0-PROD",
            Status = (intact && controlPlaneHealthy) ? "Operational" : "Degraded",
            ChainIntact = intact,
            ChainVerifiedAtUtc = verdict?.VerifiedAtUtc,
            ControlPlaneBackend = controlPlaneBackend,
            ControlPlaneHealthy = controlPlaneHealthy,
            LastTamperProofHash = lastHash,
            GlobalMerkleRoot = merkleRoot,
            ActiveSigmaRules = _sigmaEngine.ActiveRuleCount,
            // No live NTP sync client is implemented in this server build; return null rather than echoing static config.
            NtpSynchronizedWith = null,
            WormRetentionDays = _tumLogOptions.WormRetentionDays,
            TimestampUtc = DateTimeOffset.UtcNow
        };

        return Ok(response);
    }
}
