// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Authentication;

/// <summary>The authenticated caller's tenant claim; "default" for anonymous requests and work outside a request.</summary>
public sealed class HttpTenantContext : ITenantContext
{
    private readonly IHttpContextAccessor _http;

    public HttpTenantContext(IHttpContextAccessor http) => _http = http ?? throw new ArgumentNullException(nameof(http));

    public string TenantId
        => TenantScope.Current ?? (_http.HttpContext?.User.FindFirst(BearerAuthenticationDefaults.TenantClaimType)?.Value is { Length: > 0 } tenant
            ? tenant
            : TenantIds.Default);
}
