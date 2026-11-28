// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Tum.Siem.Server.Configuration;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Services;

/// <summary>
/// External enterprise OIDC Identity Provider federation service supporting Keycloak,
/// Microsoft Entra ID, Okta, Auth0, Google Workspace, and generic OIDC providers.
/// Enforces SSRF protection, PKCE S256, CSRF state, replay nonce, and cryptographic
/// JWKS id_token signature verification via <see cref="JwtSecurityTokenHandler"/>.
/// </summary>
public sealed class OidcFederationService : IOidcFederationService
{
    public const string HttpClientName = "OidcFederation";
    private const string ConfigFileName = "oidc_federation_config.json";
    private const int PendingStateLifetimeSeconds = 600; // 10 minutes
    private const int UpstreamClockSkewSeconds = 60;

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private static readonly string[] AllowedUpstreamIdTokenAlgorithms =
    [
        SecurityAlgorithms.RsaSha256,
        SecurityAlgorithms.RsaSha384,
        SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.EcdsaSha256,
        SecurityAlgorithms.EcdsaSha384,
        SecurityAlgorithms.EcdsaSha512
    ];

    private static readonly HashSet<string> BlockedMetadataHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254"
    };

    private sealed record PersistedFederationConfig
    {
        public bool Enabled { get; init; }
        public string ProviderName { get; init; } = "Enterprise SSO";
        public string ProviderType { get; init; } = ExternalOidcProviderTypes.GenericOidc;
        public string Authority { get; init; } = string.Empty;
        public string ClientId { get; init; } = string.Empty;
        public string? ClientSecret { get; init; }
        public string Scopes { get; init; } = "openid profile email";
        public string RoleClaimName { get; init; } = "groups";
        public string[] AdminRoleValues { get; init; } = ["Administrator", "Admin", "siem-admin"];
        public string[] AnalystRoleValues { get; init; } = ["SOCAnalyst", "siem-analyst"];
        public string[] AuditorRoleValues { get; init; } = ["ComplianceAuditor", "siem-auditor"];
        public string DefaultRole { get; init; } = AdminUserRoles.SocAnalyst;
        public DateTimeOffset? UpdatedAtUtc { get; init; }
    }

    private sealed record UpstreamDiscoveryMetadata(
        string Issuer,
        string AuthorizationEndpoint,
        string TokenEndpoint,
        string JwksUri);

    private sealed record PendingAuthState(
        string Nonce,
        string CodeVerifier,
        string CallbackUrl,
        string? ReturnUrl,
        string ClientId,
        string? ClientSecret,
        string RoleClaimName,
        string[] AdminRoleValues,
        string[] AnalystRoleValues,
        string[] AuditorRoleValues,
        string DefaultRole,
        string ProviderName,
        UpstreamDiscoveryMetadata Discovery,
        DateTimeOffset ExpiresAtUtc);

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly IOidcProviderService _oidcProvider;
    private readonly ILogger<OidcFederationService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly string _configFilePath;
    private readonly object _configLock = new();
    private readonly ConcurrentDictionary<string, PendingAuthState> _pendingStates = new(StringComparer.Ordinal);

    private PersistedFederationConfig _currentConfig;

    public OidcFederationService(
        IHttpClientFactory httpClientFactory,
        IOidcProviderService oidcProvider,
        IOptions<SiemServerOptions> options,
        IConfiguration configuration,
        ILogger<OidcFederationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _oidcProvider = oidcProvider ?? throw new ArgumentNullException(nameof(oidcProvider));
        ArgumentNullException.ThrowIfNull(configuration);

        _logger = logger ?? NullLogger<OidcFederationService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configFilePath = ResolveConfigFilePath(options?.Value, configuration);
        _currentConfig = LoadInitialConfigFromDisk(BuildBootstrapConfig(configuration));
    }

    /// <summary>
    /// Constructor overload accepting a direct <see cref="HttpClient"/> for deterministic unit testing
    /// with stubbed upstream OIDC IdP handlers in <c>tests/Tum.Log.Tests/</c>.
    /// </summary>
    public OidcFederationService(
        HttpClient httpClient,
        IOidcProviderService oidcProvider,
        IOptions<SiemServerOptions> options,
        IConfiguration configuration,
        ILogger<OidcFederationService>? logger = null,
        TimeProvider? timeProvider = null)
    {
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _oidcProvider = oidcProvider ?? throw new ArgumentNullException(nameof(oidcProvider));
        ArgumentNullException.ThrowIfNull(configuration);

        _logger = logger ?? NullLogger<OidcFederationService>.Instance;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _configFilePath = ResolveConfigFilePath(options?.Value, configuration);
        _currentConfig = LoadInitialConfigFromDisk(BuildBootstrapConfig(configuration));
    }

    public ExternalOidcConfigDto GetConfig()
    {
        lock (_configLock)
        {
            return ToDto(_currentConfig);
        }
    }

    public Task<ExternalOidcConfigDto> UpdateConfigAsync(
        UpdateExternalOidcConfigRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        lock (_configLock)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            PersistedFederationConfig validated = BuildValidatedConfig(request, _currentConfig, now);
            PersistConfigAtomically(validated);
            _currentConfig = validated;

            _logger.LogInformation(
                "External OIDC federation config updated: enabled={Enabled}, provider={ProviderType}, authority={Authority}",
                validated.Enabled,
                validated.ProviderType,
                validated.Authority);

            return Task.FromResult(ToDto(validated));
        }
    }

    public OidcPublicProvidersResponse GetPublicProvidersInfo()
    {
        PersistedFederationConfig snapshot;
        lock (_configLock)
        {
            snapshot = _currentConfig;
        }

        bool externalReady = IsConfigured(snapshot);
        var providers = new List<OidcPublicProviderItem>();
        if (externalReady)
        {
            providers.Add(new OidcPublicProviderItem
            {
                Id = "primary-oidc",
                Name = string.IsNullOrWhiteSpace(snapshot.ProviderName) ? "Enterprise SSO" : snapshot.ProviderName,
                ProviderType = snapshot.ProviderType,
                LoginUrl = "/api/auth/oidc/login"
            });
        }

        return new OidcPublicProvidersResponse
        {
            LocalOAuth2Enabled = true,
            ExternalOidcEnabled = externalReady,
            Providers = providers
        };
    }

    public async Task<OidcDiscoveryTestResponse> TestDiscoveryAsync(
        UpdateExternalOidcConfigRequest? overrideRequest = null,
        CancellationToken cancellationToken = default)
    {
        PersistedFederationConfig effective;
        lock (_configLock)
        {
            effective = overrideRequest != null
                ? BuildValidatedConfig(overrideRequest, _currentConfig, _currentConfig.UpdatedAtUtc)
                : _currentConfig;
        }

        if (string.IsNullOrWhiteSpace(effective.Authority))
        {
            throw new OidcFederationValidationException("Authority URL is required before testing OIDC discovery.");
        }

        ValidateEndpointUrl(effective.Authority, "Authority");

        var sw = Stopwatch.StartNew();
        try
        {
            UpstreamDiscoveryMetadata discovery = await FetchDiscoveryAsync(effective.Authority, cancellationToken)
                .ConfigureAwait(false);

            JsonWebKeySet jwks = await FetchJwksAsync(discovery.JwksUri, cancellationToken)
                .ConfigureAwait(false);

            int keyCount = jwks.GetSigningKeys().Count;
            sw.Stop();

            if (keyCount == 0)
            {
                return new OidcDiscoveryTestResponse
                {
                    Success = false,
                    Authority = effective.Authority,
                    Issuer = discovery.Issuer,
                    AuthorizationEndpoint = discovery.AuthorizationEndpoint,
                    TokenEndpoint = discovery.TokenEndpoint,
                    JwksUri = discovery.JwksUri,
                    SigningKeyCount = 0,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Message = "OIDC discovery succeeded, but jwks_uri returned zero usable signing keys.",
                    TestedAtUtc = _timeProvider.GetUtcNow()
                };
            }

            return new OidcDiscoveryTestResponse
            {
                Success = true,
                Authority = effective.Authority,
                Issuer = discovery.Issuer,
                AuthorizationEndpoint = discovery.AuthorizationEndpoint,
                TokenEndpoint = discovery.TokenEndpoint,
                JwksUri = discovery.JwksUri,
                SigningKeyCount = keyCount,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = $"OIDC discovery and JWKS verified ({keyCount} signing key(s) loaded).",
                TestedAtUtc = _timeProvider.GetUtcNow()
            };
        }
        catch (OidcFederationValidationException)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or OidcFederationUnavailableException)
        {
            sw.Stop();
            return new OidcDiscoveryTestResponse
            {
                Success = false,
                Authority = effective.Authority,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = ex.Message,
                TestedAtUtc = _timeProvider.GetUtcNow()
            };
        }
    }

    public async Task<OidcFederationAuthorizationRedirect> CreateAuthorizationRedirectAsync(
        string callbackUrl,
        string? returnUrl = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(callbackUrl) || !Uri.TryCreate(callbackUrl, UriKind.Absolute, out _))
        {
            throw new OidcFederationValidationException("A valid absolute callbackUrl is required.");
        }

        PersistedFederationConfig config;
        lock (_configLock)
        {
            config = _currentConfig;
        }

        if (!IsConfigured(config))
        {
            throw new OidcFederationUnavailableException(
                "External OIDC SSO is disabled or not configured. Configure an enabled provider via PUT /api/auth/oidc/config.");
        }

        ValidateEndpointUrl(config.Authority, "Authority");
        UpstreamDiscoveryMetadata discovery = await FetchDiscoveryAsync(config.Authority, cancellationToken)
            .ConfigureAwait(false);

        DateTimeOffset now = _timeProvider.GetUtcNow();
        PruneExpiredPendingStates(now);

        string state = GenerateSecureToken(32);
        string nonce = GenerateSecureToken(32);
        string codeVerifier = GenerateSecureToken(32);
        string codeChallenge = ComputePkceS256Challenge(codeVerifier);

        string? safeReturnUrl = SanitizeRelativeReturnUrl(returnUrl);

        _pendingStates[state] = new PendingAuthState(
            Nonce: nonce,
            CodeVerifier: codeVerifier,
            CallbackUrl: callbackUrl,
            ReturnUrl: safeReturnUrl,
            ClientId: config.ClientId,
            ClientSecret: config.ClientSecret,
            RoleClaimName: config.RoleClaimName,
            AdminRoleValues: config.AdminRoleValues,
            AnalystRoleValues: config.AnalystRoleValues,
            AuditorRoleValues: config.AuditorRoleValues,
            DefaultRole: config.DefaultRole,
            ProviderName: config.ProviderName,
            Discovery: discovery,
            ExpiresAtUtc: now.AddSeconds(PendingStateLifetimeSeconds));

        string scopes = EnsureOpenIdScope(config.Scopes);
        string query = string.Join("&", new[]
        {
            "response_type=code",
            $"client_id={Uri.EscapeDataString(config.ClientId)}",
            $"redirect_uri={Uri.EscapeDataString(callbackUrl)}",
            $"scope={Uri.EscapeDataString(scopes)}",
            $"state={Uri.EscapeDataString(state)}",
            $"nonce={Uri.EscapeDataString(nonce)}",
            $"code_challenge={Uri.EscapeDataString(codeChallenge)}",
            "code_challenge_method=S256"
        });

        string separator = discovery.AuthorizationEndpoint.Contains('?') ? "&" : "?";
        string authorizationUrl = $"{discovery.AuthorizationEndpoint}{separator}{query}";

        return new OidcFederationAuthorizationRedirect
        {
            AuthorizationUrl = authorizationUrl,
            State = state,
            ExpiresInSeconds = PendingStateLifetimeSeconds
        };
    }

    public async Task<OidcFederationCallbackResult> HandleCallbackAsync(
        string? code,
        string? state,
        string callbackUrl,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(code) || string.IsNullOrWhiteSpace(state))
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_request",
                ErrorDescription = "Both code and state query parameters are required."
            };
        }

        // Atomic single-use state consumption prevents CSRF and callback replay
        if (!_pendingStates.TryRemove(state.Trim(), out var pending))
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_state",
                ErrorDescription = "OIDC state parameter is invalid, expired, or has already been consumed."
            };
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        if (now > pending.ExpiresAtUtc)
        {
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 400,
                Error = "invalid_state",
                ErrorDescription = "OIDC authorization session has expired."
            };
        }

        // 1. Exchange authorization code at upstream token_endpoint with PKCE code_verifier
        string idToken;
        try
        {
            ValidateEndpointUrl(pending.Discovery.TokenEndpoint, "token_endpoint");
            idToken = await ExchangeUpstreamCodeForIdTokenAsync(code.Trim(), pending, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Upstream OIDC token exchange failed.");
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 401,
                Error = "upstream_token_exchange_failed",
                ErrorDescription = ex.Message
            };
        }

        // 2. Fetch upstream JWKS and cryptographically verify id_token signature, iss, aud, exp, and nonce
        ClaimsPrincipal validatedPrincipal;
        try
        {
            ValidateEndpointUrl(pending.Discovery.JwksUri, "jwks_uri");
            JsonWebKeySet jwks = await FetchJwksAsync(pending.Discovery.JwksUri, cancellationToken)
                .ConfigureAwait(false);

            validatedPrincipal = ValidateUpstreamIdToken(idToken, pending, jwks);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Upstream OIDC id_token cryptographic verification failed.");
            return new OidcFederationCallbackResult
            {
                Succeeded = false,
                StatusCode = 401,
                Error = "invalid_id_token",
                ErrorDescription = ex.Message
            };
        }

        // 3. Map upstream claims + group/role claims to canonical TUM-OpenSIEM identity
        OidcUserIdentity user = MapUpstreamClaimsToUserIdentity(validatedPrincipal, pending);

        // 4. Mint local TUM-OpenSIEM RS256 OAuth 2.0 tokens
        string issuerBaseUrl = ExtractOrigin(callbackUrl);
        OAuth2TokenResponse localTokens = _oidcProvider.IssueTokensForFederatedUser(user, issuerBaseUrl);

        _logger.LogInformation(
            "Federated OIDC login succeeded for external user '{Username}' mapped to role '{Role}' via provider '{Provider}'.",
            user.Username,
            user.Role,
            pending.ProviderName);

        return new OidcFederationCallbackResult
        {
            Succeeded = true,
            StatusCode = 200,
            Tokens = localTokens,
            User = user,
            ReturnUrl = pending.ReturnUrl
        };
    }

    internal static void ValidateEndpointUrl(string url, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            throw new OidcFederationValidationException($"{fieldName} is required.");
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            throw new OidcFederationValidationException($"{fieldName} '{url}' is not a valid absolute URI.");
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new OidcFederationValidationException($"{fieldName} must not contain embedded userinfo credentials.");
        }

        if (!string.IsNullOrEmpty(uri.Fragment))
        {
            throw new OidcFederationValidationException($"{fieldName} must not contain a URI fragment.");
        }

        string host = uri.DnsSafeHost.Trim().TrimEnd('.');
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new OidcFederationValidationException($"{fieldName} must contain a valid hostname or IP address.");
        }

        if (IsBlockedSsrfHost(host))
        {
            throw new OidcFederationValidationException(
                $"{fieldName} host '{host}' is blocked by SSRF cloud metadata and link-local protection.");
        }

        bool isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);

        if (!isHttps && !isHttp)
        {
            throw new OidcFederationValidationException(
                $"{fieldName} scheme '{uri.Scheme}' is not allowed. Only HTTPS (or HTTP on localhost/loopback) is permitted.");
        }

        if (isHttp && !IsExplicitLoopbackHost(host))
        {
            throw new OidcFederationValidationException(
                $"{fieldName} must use HTTPS. Plain HTTP is only permitted for explicit localhost/loopback development testing.");
        }
    }

    internal static bool IsBlockedSsrfHost(string host)
    {
        if (BlockedMetadataHosts.Contains(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            if (IPAddress.IsLoopback(ip))
            {
                return false;
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                // Block 169.254.0.0/16 (AWS/GCP/Azure link-local metadata 169.254.169.254, 169.254.170.2)
                if (b[0] == 169 && b[1] == 254)
                {
                    return true;
                }

                // Block 0.0.0.0/8 (unspecified / local host shortcut)
                if (b[0] == 0)
                {
                    return true;
                }
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] b = ip.GetAddressBytes();
                // Block IPv6 unspecified ::
                if (ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any))
                {
                    return true;
                }

                // Block fd00::/8 (Unique Local Address including AWS IPv6 metadata fd00:ec2::254)
                if (b[0] == 0xfd)
                {
                    return true;
                }

                // Block fe80::/10 (IPv6 link-local)
                if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80)
                {
                    return true;
                }
            }
        }

        return false;
    }

    internal static bool IsExplicitLoopbackHost(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }

            return IPAddress.IsLoopback(ip);
        }

        return false;
    }

    internal static string? MaskSecret(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return null;
        }

        string trimmed = secret.Trim();
        if (trimmed.Length <= 8)
        {
            return "****";
        }

        return $"{trimmed[..3]}...{trimmed[^4..]}";
    }

    private async Task<UpstreamDiscoveryMetadata> FetchDiscoveryAsync(
        string authority,
        CancellationToken cancellationToken)
    {
        string trimmedAuthority = authority.Trim().TrimEnd('/');
        string discoveryUrl = $"{trimmedAuthority}/.well-known/openid-configuration";
        ValidateEndpointUrl(discoveryUrl, "DiscoveryUrl");

        HttpClient client = GetHttpClient();
        using var response = await client.GetAsync(discoveryUrl, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream OIDC discovery endpoint returned HTTP {(int)response.StatusCode}.");
        }

        using var doc = JsonDocument.Parse(body);
        JsonElement root = doc.RootElement;

        string? issuer = TryGetStringProperty(root, "issuer");
        string? authorizationEndpoint = TryGetStringProperty(root, "authorization_endpoint");
        string? tokenEndpoint = TryGetStringProperty(root, "token_endpoint");
        string? jwksUri = TryGetStringProperty(root, "jwks_uri");

        if (string.IsNullOrWhiteSpace(issuer) ||
            string.IsNullOrWhiteSpace(authorizationEndpoint) ||
            string.IsNullOrWhiteSpace(tokenEndpoint) ||
            string.IsNullOrWhiteSpace(jwksUri))
        {
            throw new OidcFederationUnavailableException(
                "Upstream OIDC discovery document is missing required endpoints (issuer, authorization_endpoint, token_endpoint, or jwks_uri).");
        }

        ValidateEndpointUrl(authorizationEndpoint, "authorization_endpoint");
        ValidateEndpointUrl(tokenEndpoint, "token_endpoint");
        ValidateEndpointUrl(jwksUri, "jwks_uri");

        return new UpstreamDiscoveryMetadata(issuer, authorizationEndpoint, tokenEndpoint, jwksUri);
    }

    private async Task<JsonWebKeySet> FetchJwksAsync(string jwksUri, CancellationToken cancellationToken)
    {
        ValidateEndpointUrl(jwksUri, "jwks_uri");

        HttpClient client = GetHttpClient();
        using var response = await client.GetAsync(jwksUri, cancellationToken).ConfigureAwait(false);
        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream JWKS endpoint returned HTTP {(int)response.StatusCode}.");
        }

        return new JsonWebKeySet(body);
    }

    private async Task<string> ExchangeUpstreamCodeForIdTokenAsync(
        string code,
        PendingAuthState pending,
        CancellationToken cancellationToken)
    {
        var formFields = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "authorization_code"),
            new("code", code),
            new("redirect_uri", pending.CallbackUrl),
            new("client_id", pending.ClientId),
            new("code_verifier", pending.CodeVerifier)
        };

        if (!string.IsNullOrWhiteSpace(pending.ClientSecret))
        {
            formFields.Add(new KeyValuePair<string, string>("client_secret", pending.ClientSecret));
        }

        HttpClient client = GetHttpClient();
        using var content = new FormUrlEncodedContent(formFields);
        using var response = await client.PostAsync(pending.Discovery.TokenEndpoint, content, cancellationToken)
            .ConfigureAwait(false);

        string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new OidcFederationUnavailableException(
                $"Upstream token endpoint rejected authorization code exchange (HTTP {(int)response.StatusCode}).");
        }

        using var doc = JsonDocument.Parse(body);
        string? idToken = TryGetStringProperty(doc.RootElement, "id_token");
        if (string.IsNullOrWhiteSpace(idToken))
        {
            throw new SecurityTokenException("Upstream token response did not include an id_token.");
        }

        return idToken;
    }

    private ClaimsPrincipal ValidateUpstreamIdToken(
        string idToken,
        PendingAuthState pending,
        JsonWebKeySet jwks)
    {
        var signingKeys = jwks.GetSigningKeys();
        if (signingKeys == null || signingKeys.Count == 0)
        {
            throw new SecurityTokenException("Upstream JWKS contains no usable signing keys.");
        }

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var validationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            IssuerSigningKeys = signingKeys,
            RequireSignedTokens = true,
            ValidAlgorithms = AllowedUpstreamIdTokenAlgorithms,
            ValidateIssuer = true,
            ValidIssuer = pending.Discovery.Issuer,
            ValidateAudience = true,
            ValidAudience = pending.ClientId,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(UpstreamClockSkewSeconds),
            LifetimeValidator = (notBefore, expires, _, _) =>
            {
                DateTime nowUtc = _timeProvider.GetUtcNow().UtcDateTime;
                TimeSpan skew = TimeSpan.FromSeconds(UpstreamClockSkewSeconds);
                if (!expires.HasValue || expires.Value.Add(skew) <= nowUtc)
                {
                    return false;
                }

                if (notBefore.HasValue && notBefore.Value.Subtract(skew) > nowUtc)
                {
                    return false;
                }

                return true;
            }
        };

        ClaimsPrincipal principal = handler.ValidateToken(idToken, validationParameters, out SecurityToken validatedToken);
        if (validatedToken is not JwtSecurityToken jwt ||
            !AllowedUpstreamIdTokenAlgorithms.Contains(jwt.Header.Alg, StringComparer.Ordinal))
        {
            throw new SecurityTokenException("Upstream id_token uses an unsupported or non-asymmetric signing algorithm.");
        }

        // Strict OIDC Core §3.1.3.7 nonce verification (constant-time)
        string? tokenNonce = principal.FindFirst(JwtRegisteredClaimNames.Nonce)?.Value;
        if (string.IsNullOrWhiteSpace(tokenNonce))
        {
            throw new SecurityTokenException("Upstream id_token is missing the required nonce claim.");
        }

        byte[] actualNonce = Encoding.UTF8.GetBytes(tokenNonce);
        byte[] expectedNonce = Encoding.UTF8.GetBytes(pending.Nonce);
        if (!CryptographicOperations.FixedTimeEquals(actualNonce, expectedNonce))
        {
            throw new SecurityTokenException("Upstream id_token nonce mismatch (potential replay attack).");
        }

        return principal;
    }

    private static OidcUserIdentity MapUpstreamClaimsToUserIdentity(
        ClaimsPrincipal principal,
        PendingAuthState pending)
    {
        string sub = principal.FindFirst(JwtRegisteredClaimNames.Sub)?.Value ?? string.Empty;
        string? email = principal.FindFirst(JwtRegisteredClaimNames.Email)?.Value;
        string username = principal.FindFirst("preferred_username")?.Value
            ?? email
            ?? principal.FindFirst("upn")?.Value
            ?? sub;

        if (string.IsNullOrWhiteSpace(username))
        {
            username = "federated-user";
        }

        string fullName = principal.FindFirst("name")?.Value
            ?? BuildFullName(principal.FindFirst("given_name")?.Value, principal.FindFirst("family_name")?.Value)
            ?? username;

        string department = principal.FindFirst("department")?.Value
            ?? principal.FindFirst("org")?.Value
            ?? pending.ProviderName;

        HashSet<string> externalRoles = ExtractExternalRoleValues(principal, pending.RoleClaimName);
        string mappedRole = ResolveMappedSiemRole(externalRoles, pending);

        return new OidcUserIdentity
        {
            Username = username.Trim(),
            FullName = fullName.Trim(),
            Role = mappedRole,
            Department = department.Trim(),
            Email = email,
            Permissions = OidcProviderService.ResolvePermissionsForRole(mappedRole),
            ExternalSubject = sub,
            ExternalProvider = pending.ProviderName
        };
    }

    private static HashSet<string> ExtractExternalRoleValues(ClaimsPrincipal principal, string configuredClaimName)
    {
        var values = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var claimNamesToInspect = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            configuredClaimName,
            "groups",
            "roles",
            "role"
        };

        foreach (var claim in principal.Claims)
        {
            if (claimNamesToInspect.Contains(claim.Type))
            {
                AddClaimValueOrJsonArray(claim.Value, values);
            }
            else if (string.Equals(claim.Type, "realm_access", StringComparison.OrdinalIgnoreCase))
            {
                // Keycloak standard nested claim: { "roles": ["siem-admin", ...] }
                try
                {
                    using var doc = JsonDocument.Parse(claim.Value);
                    if (doc.RootElement.TryGetProperty("roles", out var rolesEl) &&
                        rolesEl.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var item in rolesEl.EnumerateArray())
                        {
                            if (item.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(item.GetString()))
                            {
                                values.Add(item.GetString()!.Trim());
                            }
                        }
                    }
                }
                catch (JsonException)
                {
                    // Ignore malformed nested claim
                }
            }
        }

        return values;
    }

    private static void AddClaimValueOrJsonArray(string rawValue, HashSet<string> target)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return;
        }

        string trimmed = rawValue.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                var items = JsonSerializer.Deserialize<List<string>>(trimmed);
                if (items != null)
                {
                    foreach (string item in items)
                    {
                        if (!string.IsNullOrWhiteSpace(item))
                        {
                            target.Add(item.Trim());
                        }
                    }
                    return;
                }
            }
            catch (JsonException)
            {
                // Fall through to literal value
            }
        }

        target.Add(trimmed);
    }

    private static string ResolveMappedSiemRole(HashSet<string> externalRoles, PendingAuthState pending)
    {
        if (pending.AdminRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.Administrator;
        }

        if (pending.AuditorRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.ComplianceAuditor;
        }

        if (pending.AnalystRoleValues.Any(r => externalRoles.Contains(r)))
        {
            return AdminUserRoles.SocAnalyst;
        }

        return AdminUserRoles.TryNormalize(pending.DefaultRole, out var normalized)
            ? normalized
            : AdminUserRoles.SocAnalyst;
    }

    private static string? BuildFullName(string? given, string? family)
    {
        string combined = $"{given} {family}".Trim();
        return string.IsNullOrWhiteSpace(combined) ? null : combined;
    }

    private HttpClient GetHttpClient()
    {
        if (_directHttpClient != null)
        {
            return _directHttpClient;
        }

        return _httpClientFactory!.CreateClient(HttpClientName);
    }

    private PersistedFederationConfig BuildValidatedConfig(
        UpdateExternalOidcConfigRequest request,
        PersistedFederationConfig existing,
        DateTimeOffset? updatedAtUtc)
    {
        string providerType = string.IsNullOrWhiteSpace(request.ProviderType)
            ? existing.ProviderType
            : request.ProviderType.Trim().ToLowerInvariant();

        if (!ExternalOidcProviderTypes.Allowed.Contains(providerType))
        {
            throw new OidcFederationValidationException(
                $"Unsupported OIDC providerType '{request.ProviderType}'. Allowed values: generic-oidc, keycloak, entra-id, okta, auth0, google.");
        }

        string authority = request.Authority != null
            ? request.Authority.Trim().TrimEnd('/')
            : existing.Authority;

        if (!string.IsNullOrWhiteSpace(authority))
        {
            ValidateEndpointUrl(authority, "Authority");
        }
        else if (request.Enabled)
        {
            throw new OidcFederationValidationException("Authority URL is required when external OIDC federation is enabled.");
        }

        string clientId = request.ClientId != null
            ? request.ClientId.Trim()
            : existing.ClientId;

        if (request.Enabled && string.IsNullOrWhiteSpace(clientId))
        {
            throw new OidcFederationValidationException("ClientId is required when external OIDC federation is enabled.");
        }

        string? resolvedSecret;
        if (request.ClearClientSecret)
        {
            resolvedSecret = null;
        }
        else if (!string.IsNullOrWhiteSpace(request.ClientSecret))
        {
            resolvedSecret = request.ClientSecret.Trim();
        }
        else
        {
            resolvedSecret = existing.ClientSecret;
        }

        string defaultRole = existing.DefaultRole;
        if (!string.IsNullOrWhiteSpace(request.DefaultRole))
        {
            if (!AdminUserRoles.TryNormalize(request.DefaultRole, out string canonicalRole))
            {
                throw new OidcFederationValidationException(
                    "Invalid DefaultRole. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
            }
            defaultRole = canonicalRole;
        }

        string providerName = !string.IsNullOrWhiteSpace(request.ProviderName)
            ? request.ProviderName.Trim()
            : existing.ProviderName;

        string scopes = !string.IsNullOrWhiteSpace(request.Scopes)
            ? EnsureOpenIdScope(request.Scopes)
            : existing.Scopes;

        string roleClaimName = !string.IsNullOrWhiteSpace(request.RoleClaimName)
            ? request.RoleClaimName.Trim()
            : existing.RoleClaimName;

        return new PersistedFederationConfig
        {
            Enabled = request.Enabled,
            ProviderName = providerName,
            ProviderType = providerType,
            Authority = authority,
            ClientId = clientId,
            ClientSecret = resolvedSecret,
            Scopes = scopes,
            RoleClaimName = roleClaimName,
            AdminRoleValues = NormalizeStringArray(request.AdminRoleValues, existing.AdminRoleValues),
            AnalystRoleValues = NormalizeStringArray(request.AnalystRoleValues, existing.AnalystRoleValues),
            AuditorRoleValues = NormalizeStringArray(request.AuditorRoleValues, existing.AuditorRoleValues),
            DefaultRole = defaultRole,
            UpdatedAtUtc = updatedAtUtc
        };
    }

    private static string[] NormalizeStringArray(string[]? incoming, string[] fallback)
    {
        if (incoming == null)
        {
            return fallback;
        }

        return incoming
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static string EnsureOpenIdScope(string? scopes)
    {
        var list = (scopes ?? "openid profile email")
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        if (!list.Contains("openid", StringComparer.Ordinal))
        {
            list.Insert(0, "openid");
        }

        return string.Join(' ', list);
    }

    private static bool IsConfigured(PersistedFederationConfig config)
    {
        return config.Enabled &&
               !string.IsNullOrWhiteSpace(config.Authority) &&
               !string.IsNullOrWhiteSpace(config.ClientId);
    }

    private static ExternalOidcConfigDto ToDto(PersistedFederationConfig config)
    {
        return new ExternalOidcConfigDto
        {
            Enabled = config.Enabled,
            ProviderName = config.ProviderName,
            ProviderType = config.ProviderType,
            Authority = config.Authority,
            ClientId = config.ClientId,
            HasClientSecret = !string.IsNullOrWhiteSpace(config.ClientSecret),
            ClientSecretMasked = MaskSecret(config.ClientSecret),
            Scopes = config.Scopes,
            RoleClaimName = config.RoleClaimName,
            AdminRoleValues = config.AdminRoleValues,
            AnalystRoleValues = config.AnalystRoleValues,
            AuditorRoleValues = config.AuditorRoleValues,
            DefaultRole = config.DefaultRole,
            IsConfigured = IsConfigured(config),
            UpdatedAtUtc = config.UpdatedAtUtc
        };
    }

    private static PersistedFederationConfig BuildBootstrapConfig(IConfiguration configuration)
    {
        string rawType = (configuration["Oidc:Federation:ProviderType"] ?? ExternalOidcProviderTypes.GenericOidc)
            .Trim().ToLowerInvariant();
        string providerType = ExternalOidcProviderTypes.Allowed.Contains(rawType)
            ? rawType
            : ExternalOidcProviderTypes.GenericOidc;

        bool enabled = bool.TryParse(configuration["Oidc:Federation:Enabled"], out bool parsedEnabled) && parsedEnabled;
        string authority = (configuration["Oidc:Federation:Authority"] ?? string.Empty).Trim().TrimEnd('/');
        string clientId = (configuration["Oidc:Federation:ClientId"] ?? string.Empty).Trim();
        string? clientSecret = configuration["Oidc:Federation:ClientSecret"];
        clientSecret = string.IsNullOrWhiteSpace(clientSecret) ? null : clientSecret.Trim();

        string defaultRole = AdminUserRoles.TryNormalize(configuration["Oidc:Federation:DefaultRole"], out var normalizedRole)
            ? normalizedRole
            : AdminUserRoles.SocAnalyst;

        return new PersistedFederationConfig
        {
            Enabled = enabled,
            ProviderName = (configuration["Oidc:Federation:ProviderName"] ?? "Enterprise SSO").Trim(),
            ProviderType = providerType,
            Authority = authority,
            ClientId = clientId,
            ClientSecret = clientSecret,
            Scopes = EnsureOpenIdScope(configuration["Oidc:Federation:Scopes"]),
            RoleClaimName = (configuration["Oidc:Federation:RoleClaimName"] ?? "groups").Trim(),
            DefaultRole = defaultRole
        };
    }

    private PersistedFederationConfig LoadInitialConfigFromDisk(PersistedFederationConfig bootstrap)
    {
        if (!File.Exists(_configFilePath))
        {
            return bootstrap;
        }

        try
        {
            string json = File.ReadAllText(_configFilePath, Encoding.UTF8);
            var persisted = JsonSerializer.Deserialize<PersistedFederationConfig>(json, IndentedJsonOptions);
            if (persisted != null)
            {
                return persisted with
                {
                    ProviderType = ExternalOidcProviderTypes.Allowed.Contains(persisted.ProviderType)
                        ? persisted.ProviderType.Trim().ToLowerInvariant()
                        : ExternalOidcProviderTypes.GenericOidc,
                    Authority = (persisted.Authority ?? string.Empty).Trim().TrimEnd('/'),
                    ClientId = (persisted.ClientId ?? string.Empty).Trim(),
                    Scopes = EnsureOpenIdScope(persisted.Scopes),
                    DefaultRole = AdminUserRoles.TryNormalize(persisted.DefaultRole, out var normalized)
                        ? normalized
                        : AdminUserRoles.SocAnalyst
                };
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted external OIDC config from {Path}; using bootstrap defaults.", _configFilePath);
        }

        return bootstrap;
    }

    private void PersistConfigAtomically(PersistedFederationConfig config)
    {
        string? dir = Path.GetDirectoryName(_configFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_configFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(config, IndentedJsonOptions));
            using (var fs = new FileStream(
                       tempPath,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       bufferSize: 4096,
                       options: FileOptions.WriteThrough))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }

            File.Move(tempPath, _configFilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private static string ResolveConfigFilePath(SiemServerOptions? siemOptions, IConfiguration configuration)
    {
        string rawDir = !string.IsNullOrWhiteSpace(siemOptions?.StorageDirectory)
            ? siemOptions.StorageDirectory
            : configuration["Siem:StorageDirectory"] ?? "tum_logs";

        string storageDir = Path.IsPathRooted(rawDir.Trim())
            ? rawDir.Trim()
            : Path.Combine(AppContext.BaseDirectory, rawDir.Trim());

        return Path.Combine(storageDir, ConfigFileName);
    }

    private void PruneExpiredPendingStates(DateTimeOffset now)
    {
        foreach (var kvp in _pendingStates)
        {
            if (kvp.Value.ExpiresAtUtc <= now)
            {
                _pendingStates.TryRemove(kvp.Key, out _);
            }
        }
    }

    private static string? TryGetStringProperty(JsonElement root, string propertyName)
    {
        if (root.ValueKind == JsonValueKind.Object &&
            root.TryGetProperty(propertyName, out var el) &&
            el.ValueKind == JsonValueKind.String)
        {
            return el.GetString();
        }

        return null;
    }

    private static string ExtractOrigin(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        }

        return "https://localhost";
    }

    private static string? SanitizeRelativeReturnUrl(string? returnUrl)
    {
        if (string.IsNullOrWhiteSpace(returnUrl))
        {
            return null;
        }

        string trimmed = returnUrl.Trim();
        // Prevent open-redirect: only allow single-leading-slash relative paths
        if (trimmed.StartsWith('/') && !trimmed.StartsWith("//", StringComparison.Ordinal) && !trimmed.StartsWith("/\\", StringComparison.Ordinal))
        {
            return trimmed;
        }

        return null;
    }

    private static string GenerateSecureToken(int byteCount)
    {
        return Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(byteCount));
    }

    private static string ComputePkceS256Challenge(string codeVerifier)
    {
        return Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(codeVerifier)));
    }
}
