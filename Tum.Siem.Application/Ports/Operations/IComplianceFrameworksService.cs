// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Evaluates runtime SIEM controls and live forensic WORM evidence against
/// PCI DSS v4.0, GDPR, HIPAA, NIST SP 800-53 Rev 5, and AICPA SOC 2 TSC.
/// </summary>
public interface IComplianceFrameworksService
{
    Task<MultiFrameworkComplianceResponse> EvaluateAllAsync(CancellationToken cancellationToken = default);
}
