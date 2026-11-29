// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Domain.Entities.Identity;
namespace Tum.Siem.Application.Ports.Identity;

/// <summary>
/// Standards-compliant OAuth 2.0 (RFC 6749, RFC 7636 PKCE S256, RFC 7009 Revocation)
/// and OpenID Connect Core 1.0 (Discovery, RS256 JWKS, ID Token, UserInfo) provider service.
/// </summary>
public interface IOidcProviderService
{
    /// <summary>
    /// Returns the OpenID Connect Discovery 1.0 document for the given issuer base URL.
    /// </summary>
    OidcDiscoveryDocument GetDiscoveryDocument(string issuerBaseUrl);

    /// <summary>
    /// Returns the RFC 7517 public JSON Web Key Set (RS256) used to verify issued JWTs.
    /// </summary>
    JsonWebKeySetDocument GetJwks();

    /// <summary>
    /// Validates client, redirect_uri allowlist, mandatory PKCE S256 challenge, and user credentials,
    /// then issues a single-use 60-second authorization code.
    /// </summary>
    OAuth2OperationResult<OAuth2AuthorizeResponse> AuthorizeWithCredentials(
        OAuth2AuthorizeRequest request,
        string issuerBaseUrl);

    /// <summary>
    /// Exchanges an authorization code (with PKCE S256 code_verifier) or rotates a refresh token
    /// (with replay detection and family revocation) for RS256 JWT tokens.
    /// </summary>
    OAuth2OperationResult<OAuth2TokenResponse> ExchangeToken(
        OAuth2TokenRequest request,
        string issuerBaseUrl);

    /// <summary>
    /// Cryptographically validates an RS256 access token signature, lifetime, token_use, and revocation status.
    /// </summary>
    OidcTokenPrincipal? ValidateAccessToken(string? token);

    /// <summary>
    /// Revokes an access token (by jti) or refresh token (revoking its entire token family) per RFC 7009.
    /// Returns <c>false</c> for a token this provider does not recognize.
    /// </summary>
    /// <exception cref="OidcRevocationStorageException">The revocation could not be persisted; answer with a
    /// retryable error (HTTP 503) so the client retries.</exception>
    bool RevokeToken(string? token);

    /// <summary>
    /// Builds the OpenID Connect UserInfo response from a validated token principal.
    /// </summary>
    OidcUserInfoResponse GetUserInfo(OidcTokenPrincipal principal);

    /// <summary>
    /// Issues TUM-OpenSIEM RS256 access_token, id_token, and refresh_token for a user authenticated
    /// via an external enterprise OIDC Identity Provider.
    /// </summary>
    OAuth2TokenResponse IssueTokensForFederatedUser(
        OidcUserIdentity user,
        string issuerBaseUrl);
}

/// <summary>A revocation was accepted but could not be persisted; it is safe (and necessary) to retry.</summary>
public sealed class OidcRevocationStorageException()
    : Exception("The token revocation could not be persisted. Retry the request.");
