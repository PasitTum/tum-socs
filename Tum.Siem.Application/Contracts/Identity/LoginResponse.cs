// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Application.Contracts.Identity;

/// <summary>
/// Authentication outcome containing access token and user identity.
/// </summary>
public sealed record LoginResponse
{
    public string Token { get; init; } = string.Empty;
    public string TokenType { get; init; } = "Bearer";
    public int ExpiresInSeconds { get; init; } = 86400;
    public UserProfileDto User { get; init; } = new();
}
