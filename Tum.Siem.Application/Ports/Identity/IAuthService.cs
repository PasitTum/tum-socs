// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Identity;
namespace Tum.Siem.Application.Ports.Identity;

/// <summary>
/// Service contract for sovereign user authentication, session lifecycle, and RBAC user administration.
/// </summary>
public interface IAuthService
{
    /// <summary>
    /// Authenticates credentials and issues a cryptographic session token.
    /// </summary>
    LoginResponse? Authenticate(LoginRequest request);

    /// <summary>
    /// Validates an incoming bearer token and extracts user profile.
    /// </summary>
    UserProfileDto? ValidateToken(string? token);

    /// <summary>
    /// Revokes an active bearer token so subsequent validation attempts fail closed.
    /// </summary>
    bool RevokeToken(string? token);

    /// <summary>
    /// Returns all managed user accounts without sensitive password hashes or salts.
    /// </summary>
    IReadOnlyList<ManagedUserDto> GetUsers();

    /// <summary>
    /// Validates, creates, and atomically persists a new user account.
    /// </summary>
    (ManagedUserDto? User, string? Error) CreateUser(CreateUserRequest request, string? actorUsername = null, string? actorAccountId = null);

    /// <summary>
    /// Updates an existing user's profile, role, permissions, active state, or password with last-admin fail-closed protection.
    /// </summary>
    (ManagedUserDto? User, string? Error) UpdateUser(string username, UpdateUserRequest request, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Deletes a user account with self-delete and last-admin fail-closed protection.
    /// </summary>
    (bool Deleted, string? Error) DeleteUser(string username, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Lists all configured RBAC permission groups and their members.
    /// </summary>
    IReadOnlyList<PermissionGroupDto> GetPermissionGroups();

    /// <summary>
    /// Creates a new RBAC permission group with validated permissions and optional member usernames.
    /// </summary>
    (PermissionGroupDto? Group, string? Error) CreatePermissionGroup(UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Updates an existing RBAC permission group (name, description, permissions, and member list).
    /// </summary>
    (PermissionGroupDto? Group, string? Error) UpdatePermissionGroup(string groupId, UpsertPermissionGroupRequest request, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Adds a single user to an RBAC permission group.
    /// </summary>
    (PermissionGroupDto? Group, string? Error) AddUserToGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Removes a single user from an RBAC permission group.
    /// </summary>
    (PermissionGroupDto? Group, string? Error) RemoveUserFromGroup(string groupId, string username, string? actorUsername, string? actorAccountId = null);

    /// <summary>
    /// Deletes an RBAC permission group and immediately removes group-inherited permissions from former members.
    /// </summary>
    (bool Deleted, string? Error) DeletePermissionGroup(string groupId, string? actorUsername, string? actorAccountId = null);
}
