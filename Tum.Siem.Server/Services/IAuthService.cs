// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using Tum.Siem.Server.DTOs.Requests;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Services;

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
    (ManagedUserDto? User, string? Error) CreateUser(CreateUserRequest request);

    /// <summary>
    /// Updates an existing user's profile, role, permissions, active state, or password with last-admin fail-closed protection.
    /// </summary>
    (ManagedUserDto? User, string? Error) UpdateUser(string username, UpdateUserRequest request, string? actorUsername);

    /// <summary>
    /// Deletes a user account with self-delete and last-admin fail-closed protection.
    /// </summary>
    (bool Deleted, string? Error) DeleteUser(string username, string? actorUsername);
}
