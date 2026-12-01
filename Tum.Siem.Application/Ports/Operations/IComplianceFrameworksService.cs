// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Evaluates runtime SIEM controls and live forensic WORM evidence against
/// PCI DSS v4.0, GDPR, HIPAA, NIST SP 800-53 Rev 5, AICPA SOC 2 TSC, ISO/IEC 27001:2022 Annex A,
/// NIST CSF 2.0 and an AI readiness pack.
/// </summary>
public interface IComplianceFrameworksService
{
    Task<MultiFrameworkComplianceResponse> EvaluateAllAsync(CancellationToken cancellationToken = default);
}
