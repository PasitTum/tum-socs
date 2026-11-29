// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// CWE-863 follow-ups to #71: a federated identity whose name equals a local account must not borrow that
/// account's privileges, and a delegated password reset must stay within the caller's own authority.
/// </summary>
public class FederatedActorAndResetScopeTests
{
    private const string Password = "StrongPassword!2026";

    private static readonly string[] ManagerPermissions =
    {
        SiemPermissions.UsersRead, SiemPermissions.UsersManage, SiemPermissions.LogsRead
    };

    private static AuthService CreateAuth()
    {
        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            new[] { new AuthBootstrapUser { Username = "admin", Password = Password, FullName = "Admin", Role = AdminUserRoles.Administrator } },
            storageDirectory: null);

        Assert.Null(auth.CreateUser(new CreateUserRequest
        {
            Username = "manager", Password = Password, Role = AdminUserRoles.SocAnalyst, Permissions = ManagerPermissions
        }).Error);
        Assert.Null(auth.CreateUser(new CreateUserRequest
        {
            Username = "analyst", Password = Password, Role = AdminUserRoles.SocAnalyst, Permissions = new[] { SiemPermissions.LogsRead }
        }).Error);
        Assert.Null(auth.CreateUser(new CreateUserRequest
        {
            Username = "auditor", Password = Password, Role = AdminUserRoles.ComplianceAuditor, Permissions = new[] { SiemPermissions.AuditRead }
        }).Error);
        return auth;
    }

    /// <summary>A controller whose session carries the claims the bearer handler issues, including the auth source.</summary>
    private static UsersController Controller(AuthService auth, string username, string role, string authSource)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, username),
            new(ClaimTypes.Name, username),
            new(ClaimTypes.Role, role),
            new(BearerAuthenticationDefaults.AuthSourceClaimType, authSource)
        };
        if (role == AdminUserRoles.Administrator)
        {
            claims.Add(new Claim(ClaimTypes.Role, "Admin"));
        }

        return new UsersController(auth)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")) }
            }
        };
    }

    private static CreateUserRequest NewAdmin(string username) => new()
    {
        Username = username, Password = Password, Role = AdminUserRoles.Administrator
    };

    private static string Detail(IActionResult result)
        => Assert.IsType<ProblemDetails>(Assert.IsAssignableFrom<ObjectResult>(result).Value).Detail!;

    [Fact]
    public void Federated_Identity_Named_Like_The_Local_Admin_Does_Not_Get_Admin_Rights()
    {
        var auth = CreateAuth();
        var federated = Controller(auth, "admin", AdminUserRoles.SocAnalyst, BearerAuthenticationDefaults.FederatedAuthSource);

        var result = federated.CreateUser(NewAdmin("rogue.admin"));

        Assert.IsNotType<CreatedResult>(result);
        Assert.Contains("Privilege escalation blocked", Detail(result));
        Assert.DoesNotContain(auth.GetUsers(), u => u.Username == "rogue.admin");
    }

    [Fact]
    public void Bootstrapped_Account_Named_With_The_Federated_Prefix_Is_Skipped_And_Cannot_Be_Borrowed()
    {
        var auth = AuthService.CreateWithUsers(
            NullLogger<AuthService>.Instance,
            new[]
            {
                new AuthBootstrapUser { Username = "admin", Password = Password, FullName = "Admin", Role = AdminUserRoles.Administrator },
                new AuthBootstrapUser { Username = "federated:admin", Password = Password, FullName = "Shadow", Role = AdminUserRoles.Administrator }
            },
            storageDirectory: null);
        var federated = Controller(auth, "admin", AdminUserRoles.SocAnalyst, BearerAuthenticationDefaults.FederatedAuthSource);

        var result = federated.CreateUser(NewAdmin("rogue.admin"));

        Assert.DoesNotContain(auth.GetUsers(), u => u.Username.Contains(':'));
        Assert.Contains("Privilege escalation blocked", Detail(result));
        Assert.DoesNotContain(auth.GetUsers(), u => u.Username == "rogue.admin");
    }

    [Fact]
    public void Local_Admin_Session_Keeps_Full_Authority()
    {
        var auth = CreateAuth();
        var local = Controller(auth, "admin", AdminUserRoles.Administrator, BearerAuthenticationDefaults.LocalAuthSource);

        Assert.IsType<CreatedResult>(local.CreateUser(NewAdmin("second.admin")));
    }

    [Fact]
    public void Delegated_Reset_Is_Allowed_Only_Within_The_Callers_Authority()
    {
        var auth = CreateAuth();
        var manager = Controller(auth, "manager", AdminUserRoles.SocAnalyst, BearerAuthenticationDefaults.LocalAuthSource);

        // analyst holds only logs:read, which the manager holds: allowed.
        Assert.IsType<OkObjectResult>(manager.UpdateUser("analyst", new UpdateUserRequest { NewPassword = "AnalystReset!2026" }));
        Assert.NotNull(auth.Authenticate(new LoginRequest { Username = "analyst", Password = "AnalystReset!2026" }));

        // auditor holds audit:read, which the manager does not: taking the account over would be an escalation.
        string error = Detail(manager.UpdateUser("auditor", new UpdateUserRequest { NewPassword = "AuditorReset!2026" }));
        Assert.Contains(SiemPermissions.AuditRead, error);
        Assert.Null(auth.Authenticate(new LoginRequest { Username = "auditor", Password = "AuditorReset!2026" }));
        Assert.NotNull(auth.Authenticate(new LoginRequest { Username = "auditor", Password = Password }));
    }

    [Fact]
    public void Administrator_Can_Still_Reset_Any_Non_Admin_Password()
    {
        var auth = CreateAuth();
        var admin = Controller(auth, "admin", AdminUserRoles.Administrator, BearerAuthenticationDefaults.LocalAuthSource);

        Assert.IsType<OkObjectResult>(admin.UpdateUser("auditor", new UpdateUserRequest { NewPassword = "AuditorReset!2026" }));
    }
}
