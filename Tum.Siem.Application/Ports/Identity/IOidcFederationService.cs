// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Application.Ports.Identity;

/// <summary>
/// External enterprise OIDC Identity Provider federation service (Keycloak, Microsoft Entra ID,
/// Okta, Auth0, Google Workspace, generic OIDC) with SSRF protection, PKCE S256, nonce/state
/// verification, cryptographic JWKS id_token validation, and SIEM role mapping.
/// </summary>
public interface IOidcFederationService
{
    /// <summary>
    /// Returns the sanitized external OIDC configuration with masked client secret.
    /// </summary>
    ExternalOidcConfigDto GetConfig();

    /// <summary>
    /// Validates and atomically persists external OIDC federation configuration.
    /// </summary>
    Task<ExternalOidcConfigDto> UpdateConfigAsync(
        UpdateExternalOidcConfigRequest request,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Returns publicly visible SSO provider descriptors for the login UI.
    /// </summary>
    OidcPublicProvidersResponse GetPublicProvidersInfo();

    /// <summary>
    /// Fetches the upstream OIDC discovery document and JWKS (enforcing SSRF guards) to verify connectivity.
    /// </summary>
    Task<OidcDiscoveryTestResponse> TestDiscoveryAsync(
        UpdateExternalOidcConfigRequest? overrideRequest = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Generates an upstream OIDC authorization redirect URL with CSPRNG state, nonce, and PKCE S256 challenge.
    /// </summary>
    Task<OidcFederationAuthorizationRedirect> CreateAuthorizationRedirectAsync(
        string callbackUrl,
        string? returnUrl = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Validates callback state, exchanges the authorization code with PKCE code_verifier, cryptographically
    /// verifies the upstream id_token against the IdP JWKS (signature, iss, aud, exp, nonce), maps SIEM roles,
    /// and mints local TUM-OpenSIEM RS256 OAuth 2.0 tokens.
    /// </summary>
    Task<OidcFederationCallbackResult> HandleCallbackAsync(
        string? code,
        string? state,
        string callbackUrl,
        CancellationToken cancellationToken = default);
}
