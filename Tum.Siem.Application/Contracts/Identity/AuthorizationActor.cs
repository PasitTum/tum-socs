// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Identity;

/// <summary>
/// The authenticated caller of a user/group mutation, taken from the server-validated session
/// (local session or federated OIDC token), not from a username lookup. Federated callers have no
/// local registry record, and a federated name may collide with a local account, so authorization
/// must use the role and permissions the caller was actually issued.
/// </summary>
/// <param name="Username">Caller identity, used for audit and self-protection checks only.</param>
/// <param name="IsAdministrator">True when the session carries the Administrator role.</param>
/// <param name="Permissions">The caller's effective permission codes from the session.</param>
public sealed record AuthorizationActor(string Username, bool IsAdministrator, IReadOnlyCollection<string> Permissions);
