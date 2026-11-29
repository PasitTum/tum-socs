// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Cached WORM chain-integrity verdict for endpoints anyone can reach, which must not run a full ledger
/// scan per request (CWE-400).
/// </summary>
public interface IWormIntegrityStatus
{
    /// <summary>
    /// Returns the cached verdict, starting a bounded, single-flight background re-verification when it is stale.
    /// Null only if no verification has completed yet and the first attempt failed.
    /// </summary>
    Task<WormIntegritySnapshot?> GetAsync();

    /// <summary>Publishes a verdict from a full verification that ran elsewhere (e.g. an authenticated verify endpoint).</summary>
    void Record(bool chainIntact);
}
