// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Authorization;
using Tum.Siem.Server.Services;

namespace Tum.Siem.Server.Authentication;

/// <summary>
/// Authentication scheme constants for TUM-OpenSIEM Bearer token authentication.
/// </summary>
public static class BearerAuthenticationDefaults
{
    public const string AuthenticationScheme = "Bearer";
}

/// <summary>
/// ASP.NET Core authentication handler that validates signed Bearer tokens via <see cref="IAuthService"/>
/// and populates <see cref="ClaimsPrincipal"/> with identity and role claims.
/// </summary>
public sealed class BearerTokenAuthenticationHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IAuthService _authService;

    public BearerTokenAuthenticationHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        IAuthService authService)
        : base(options, logger, encoder)
    {
        _authService = authService ?? throw new ArgumentNullException(nameof(authService));
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("Authorization", out var authHeaderValues))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string? header = authHeaderValues.FirstOrDefault();
        if (string.IsNullOrWhiteSpace(header) ||
            !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        string token = header.Substring(7).Trim();
        if (string.IsNullOrEmpty(token))
        {
            return Task.FromResult(AuthenticateResult.Fail("Bearer token is empty."));
        }

        var profile = _authService.ValidateToken(token);
        if (profile == null)
        {
            return Task.FromResult(AuthenticateResult.Fail("Invalid, expired, or revoked Bearer token."));
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, profile.Username),
            new(ClaimTypes.Name, profile.Username),
            new(ClaimTypes.Role, profile.Role)
        };

        // Map Administrator profile role to "Admin" role claim so [Authorize(Roles = "Admin")] evaluates consistently.
        if (string.Equals(profile.Role, "Administrator", StringComparison.OrdinalIgnoreCase))
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        if (!string.IsNullOrWhiteSpace(profile.FullName))
        {
            claims.Add(new Claim("full_name", profile.FullName));
        }

        if (!string.IsNullOrWhiteSpace(profile.Department))
        {
            claims.Add(new Claim("department", profile.Department));
        }

        var effectivePermissions = profile.Permissions is { Count: > 0 }
            ? profile.Permissions
            : SiemPermissions.GetDefaultPermissionsForRole(profile.Role);

        foreach (string permission in effectivePermissions)
        {
            if (!string.IsNullOrWhiteSpace(permission))
            {
                claims.Add(new Claim(SiemPermissions.ClaimType, permission));
            }
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!Response.HasStarted)
        {
            Response.Headers.WWWAuthenticate = BearerAuthenticationDefaults.AuthenticationScheme;
        }

        return base.HandleChallengeAsync(properties);
    }
}
