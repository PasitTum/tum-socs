// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>A WORM chain-integrity verdict and when it was computed.</summary>
/// <param name="ChainIntact">Verdict of the full verification.</param>
/// <param name="VerifiedAtUtc">When it completed.</param>
public sealed record WormIntegritySnapshot(bool ChainIntact, DateTimeOffset VerifiedAtUtc);
