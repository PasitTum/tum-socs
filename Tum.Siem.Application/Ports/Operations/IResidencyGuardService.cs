// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>Cross-border data residency: pre-flight destination checks and the anonymized regional rollup.</summary>
public interface IResidencyGuardService
{
    ResidencyCheckResponse Check();

    /// <exception cref="InvalidOperationException">No region salt is configured (the rollup would not be anonymized).</exception>
    Task<ResidencyRollupResponse> BuildRollupAsync(int days, CancellationToken cancellationToken = default);
}
