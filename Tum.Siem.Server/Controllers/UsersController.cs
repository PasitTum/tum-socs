// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Server.Authorization;
using Tum.Siem.Server.Models;
using Tum.Siem.Server.Services;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Administrator RBAC user management endpoints.
/// Never serializes password hashes, salts, or plaintext credentials.
/// </summary>
[Authorize(Policy = SiemPermissions.UsersManage)]
[ApiController]
[Route("api/users")]
[Produces("application/json")]
public sealed class UsersController : ControllerBase
{
    private readonly IAuthService _authService;

    public UsersController(IAuthService authService)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
    }

    /// <summary>
    /// Lists all configured SIEM user accounts (sanitized metadata only).
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<ManagedUserDto>), StatusCodes.Status200OK)]
    public IActionResult GetUsers()
    {
        return Ok(_authService.GetUsers());
    }

    /// <summary>
    /// Returns the canonical 22-permission catalog and default role templates for RBAC assignment.
    /// </summary>
    [HttpGet("permissions")]
    [ProducesResponseType(typeof(PermissionCatalogResponse), StatusCodes.Status200OK)]
    public IActionResult GetPermissionCatalog()
    {
        return Ok(SiemPermissions.BuildCatalogResponse());
    }

    /// <summary>
    /// Creates a new user account with PBKDF2-SHA256 password hashing and atomic persistence.
    /// </summary>
    [HttpPost]
    [ProducesResponseType(typeof(ManagedUserDto), StatusCodes.Status201Created)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult CreateUser([FromBody] CreateUserRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid User Payload",
                Detail = "User creation request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var (user, error) = _authService.CreateUser(request);
        if (error != null)
        {
            if (error.Contains("already exists", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new ProblemDetails
                {
                    Title = "User Already Exists",
                    Detail = error,
                    Status = StatusCodes.Status409Conflict
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Creation Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Created($"/api/users/{Uri.EscapeDataString(user!.Username)}", user);
    }

    /// <summary>
    /// Updates an existing user's profile, role, active status, or password.
    /// </summary>
    [HttpPut("{username}")]
    [ProducesResponseType(typeof(ManagedUserDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult UpdateUser(string username, [FromBody] UpdateUserRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Update Payload",
                Detail = "User update request body is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        string? actorUsername = ResolveActorUsername();
        var (user, error) = _authService.UpdateUser(username, request, actorUsername);
        if (error != null)
        {
            if (error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "User Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Update Failed",
                Detail = error,
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(user);
    }

    /// <summary>
    /// Deletes a user account (guards against self-deletion and deleting the last active Administrator).
    /// </summary>
    [HttpDelete("{username}")]
    [ProducesResponseType(typeof(DeleteUserResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public IActionResult DeleteUser(string username)
    {
        string? actorUsername = ResolveActorUsername();
        var (deleted, error) = _authService.DeleteUser(username, actorUsername);
        if (!deleted)
        {
            if (error != null && error.Contains("not found", StringComparison.OrdinalIgnoreCase))
            {
                return NotFound(new ProblemDetails
                {
                    Title = "User Not Found",
                    Detail = error,
                    Status = StatusCodes.Status404NotFound
                });
            }

            return BadRequest(new ProblemDetails
            {
                Title = "User Deletion Rejected",
                Detail = error ?? "Unable to delete user account.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        return Ok(new DeleteUserResponse
        {
            Deleted = true,
            Username = username.Trim()
        });
    }

    private string? ResolveActorUsername()
        => User?.FindFirstValue(ClaimTypes.NameIdentifier) ?? User?.Identity?.Name;
}
