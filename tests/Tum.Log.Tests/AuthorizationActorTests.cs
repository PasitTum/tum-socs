// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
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
using Tum.Siem.Server.Controllers;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// TS-18 / CWE-863: user and group mutations authorize the caller by its session role and permissions,
/// so federated callers (no local record), federated names colliding with a local Administrator, and
/// unresolved actors cannot skip the delegation checks; delegated password resets stay within the caller's authority.
/// </summary>
public class AuthorizationActorTests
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
            new[]
            {
                new AuthBootstrapUser { Username = "admin", Password = Password, FullName = "Admin", Role = AdminUserRoles.Administrator }
            },
            storageDirectory: null);

        // System calls (no actor) set up the fixture accounts.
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

    /// <summary>A controller whose caller carries exactly the given session claims (as the bearer handler issues them).</summary>
    private static UsersController Controller(AuthService auth, string username, string role, params string[] permissions)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, username),
            new(ClaimTypes.Name, username),
            new(ClaimTypes.Role, role)
        };
        claims.AddRange(permissions.Select(p => new Claim(SiemPermissions.ClaimType, p)));

        return new UsersController(auth)
        {
            ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer")) }
            }
        };
    }

    private static string ErrorDetail(IActionResult result)
        => Assert.IsType<ProblemDetails>(Assert.IsType<BadRequestObjectResult>(result).Value).Detail!;

    private static CreateUserRequest NewAdminRequest(string username) => new()
    {
        Username = username, Password = Password, Role = AdminUserRoles.Administrator
    };

    [Fact]
    public void Federated_Caller_Without_Local_Record_Cannot_Create_An_Administrator()
    {
        var auth = CreateAuth();
        var federated = Controller(auth, "alice@idp.example", AdminUserRoles.SocAnalyst, ManagerPermissions);

        string error = ErrorDetail(federated.CreateUser(NewAdminRequest("rogue.admin")));

        Assert.Contains("Privilege escalation blocked", error);
        Assert.DoesNotContain(auth.GetUsers(), u => u.Username == "rogue.admin");
    }

    [Fact]
    public void Federated_Name_Colliding_With_Local_Admin_Is_Authorized_By_Its_Own_Session_Not_The_Local_Account()
    {
        var auth = CreateAuth();
        // Session says SOCAnalyst; the local account named "admin" is an Administrator. The session must win.
        var colliding = Controller(auth, "admin", AdminUserRoles.SocAnalyst, ManagerPermissions);

        Assert.Contains("Privilege escalation blocked", ErrorDetail(colliding.CreateUser(NewAdminRequest("rogue.admin"))));
        Assert.Contains("Privilege escalation blocked", ErrorDetail(colliding.UpdateUser("analyst", new UpdateUserRequest
        {
            Permissions = new[] { SiemPermissions.LogsRead, SiemPermissions.GroupsManage }
        })));
    }

    [Fact]
    public void Federated_Administrator_Session_Keeps_Full_Authority()
    {
        var auth = CreateAuth();
        var federatedAdmin = Controller(auth, "root@idp.example", AdminUserRoles.Administrator, SiemPermissions.UsersManage);

        Assert.IsType<CreatedResult>(federatedAdmin.CreateUser(NewAdminRequest("second.admin")));
    }

    [Fact]
    public void Unresolved_Actor_Name_Is_Fail_Closed_Instead_Of_Unchecked()
    {
        var auth = CreateAuth();

        var (created, error) = auth.CreateUser(NewAdminRequest("rogue.admin"), actorUsername: "ghost.user");
        Assert.Null(created);
        Assert.Contains("Privilege escalation blocked", error);

        var (_, permError) = auth.CreateUser(new CreateUserRequest
        {
            Username = "rogue.analyst", Password = Password, Role = AdminUserRoles.SocAnalyst, Permissions = new[] { SiemPermissions.LogsRead }
        }, actorUsername: "ghost.user");
        Assert.Contains("do not hold", permError);
    }

    [Fact]
    public void Delegated_Manager_Cannot_Reset_An_Administrator_Password()
    {
        var auth = CreateAuth();
        var manager = Controller(auth, "manager", AdminUserRoles.SocAnalyst, ManagerPermissions);

        string error = ErrorDetail(manager.UpdateUser("admin", new UpdateUserRequest { NewPassword = "TakenOver!Password2026" }));

        Assert.Contains("Only an Administrator", error);
        Assert.Null(auth.Authenticate(new LoginRequest { Username = "admin", Password = "TakenOver!Password2026" }));
        Assert.NotNull(auth.Authenticate(new LoginRequest { Username = "admin", Password = Password }));
    }

    [Fact]
    public void Delegated_Manager_Can_Only_Reset_Passwords_Within_Its_Own_Authority()
    {
        var auth = CreateAuth();
        var manager = Controller(auth, "manager", AdminUserRoles.SocAnalyst, ManagerPermissions);

        // analyst holds logs:read only, which the manager holds: allowed.
        Assert.IsType<OkObjectResult>(manager.UpdateUser("analyst", new UpdateUserRequest { NewPassword = "AnalystReset!2026" }));
        Assert.NotNull(auth.Authenticate(new LoginRequest { Username = "analyst", Password = "AnalystReset!2026" }));

        // auditor holds audit:read, which the manager does not: taking that account over would be an escalation.
        string error = ErrorDetail(manager.UpdateUser("auditor", new UpdateUserRequest { NewPassword = "AuditorReset!2026" }));
        Assert.Contains(SiemPermissions.AuditRead, error);
        Assert.Null(auth.Authenticate(new LoginRequest { Username = "auditor", Password = "AuditorReset!2026" }));
    }

    [Fact]
    public void Administrator_Can_Still_Reset_Any_Password()
    {
        var auth = CreateAuth();
        var admin = Controller(auth, "admin", AdminUserRoles.Administrator, SiemPermissions.UsersManage);

        Assert.IsType<OkObjectResult>(admin.UpdateUser("auditor", new UpdateUserRequest { NewPassword = "AuditorReset!2026" }));
    }

    [Fact]
    public void Non_Administrator_Cannot_Delete_An_Administrator()
    {
        var auth = CreateAuth();
        Assert.Null(auth.CreateUser(NewAdminRequest("second.admin")).Error);
        var deleter = Controller(auth, "manager", AdminUserRoles.SocAnalyst, SiemPermissions.UsersDelete);

        Assert.Contains("Only an Administrator", ErrorDetail(deleter.DeleteUser("second.admin")));
        Assert.Contains(auth.GetUsers(), u => u.Username == "second.admin");
    }

    [Fact]
    public void Federated_Caller_Cannot_Delegate_A_Group_With_Permissions_It_Does_Not_Hold()
    {
        var auth = CreateAuth();
        Assert.Null(auth.CreatePermissionGroup(new UpsertPermissionGroupRequest
        {
            Name = "Group Admins", Permissions = new[] { SiemPermissions.GroupsManage }
        }, actorUsername: null).Error);
        string groupId = Assert.Single(auth.GetPermissionGroups(), g => g.Name == "Group Admins").GroupId;

        var federated = Controller(auth, "alice@idp.example", AdminUserRoles.SocAnalyst, SiemPermissions.GroupsManage, SiemPermissions.LogsRead);
        // Holds groups:manage, so adding to this group is fine...
        Assert.IsType<OkObjectResult>(federated.AddUserToGroup(groupId, "analyst"));

        var limited = Controller(auth, "bob@idp.example", AdminUserRoles.SocAnalyst, SiemPermissions.LogsRead);
        // ...but a caller without it cannot hand it out.
        var result = limited.AddUserToGroup(groupId, "auditor");
        Assert.IsNotType<OkObjectResult>(result);
    }

    [Fact]
    public void Http_Caller_Without_An_Identity_Never_Becomes_A_System_Caller()
    {
        var auth = CreateAuth();
        var anonymous = new UsersController(auth)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };

        Assert.Contains("Privilege escalation blocked", ErrorDetail(anonymous.CreateUser(NewAdminRequest("rogue.admin"))));
    }
}
