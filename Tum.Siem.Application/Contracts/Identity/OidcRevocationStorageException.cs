// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Identity;

/// <summary>A revocation was accepted but could not be persisted; it is safe (and necessary) to retry.</summary>
public sealed class OidcRevocationStorageException()
    : Exception("The token revocation could not be persisted. Retry the request.");
