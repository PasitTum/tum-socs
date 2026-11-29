// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Domain.Entities.Endpoint;
namespace Tum.Siem.Application.Ports.Endpoint;

/// <summary>
/// Evaluates live Security Configuration Assessment (SCA) baseline controls and
/// correlates software package coordinates against the upstream OSV.dev batch API.
/// </summary>
public interface IPostureAndCveService
{
    /// <summary>
    /// Evaluates real runtime SIEM configuration, authentication posture, storage directory writability,
    /// and governance thresholds against Thai CCA Sec. 26, PDPA, and EI-VS security controls.
    /// </summary>
    ScaBaselineReport EvaluateScaBaseline();

    /// <summary>
    /// Queries the pinned OSV.dev batch endpoint (<c>https://api.osv.dev/v1/querybatch</c>)
    /// for vulnerabilities affecting the supplied package coordinates (max 100 per batch).
    /// Fails closed with <see cref="OsvUpstreamUnavailableException"/> when OSV.dev is unreachable.
    /// </summary>
    Task<CveScanResponse> ScanPackagesForCvesAsync(
        CveScanRequest request,
        CancellationToken cancellationToken = default);
}
