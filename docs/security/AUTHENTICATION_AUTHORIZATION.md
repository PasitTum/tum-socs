# Authentication & Authorization (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · Verified against `AuthService`, `OidcProviderService`, `OidcFederationService`, `BearerTokenAuthenticationHandler`, `AgentFleetService`, and `Program.cs`.

---

## 1. Identity & Token Architecture

```mermaid
flowchart LR
    OP["Operator Browser (Tum.Siem.Web)"] -->|Login / PKCE OIDC| AUTH["Auth / OAuth2OidcController"]
    EXT["External IdP (Google / MS / GitHub / OIDC)"] <-->|OIDC Discovery + Callback| FED["OidcFederationController"]
    AGENT["Tum.Siem.Agent"] -->|X-Agent-Token Header| AGAPI["AgentIngest / Heartbeat Controllers"]

    AUTH -->|HMAC Bearer OR RS256 OIDC JWT| HANDLER["BearerTokenAuthenticationHandler"]
    FED -->|Mapped Role & Claims| HANDLER
    HANDLER -->|Policies: SiemPermissions.*| CTRL["29 Protected Controllers"]
```

---

## 2. Authentication Mechanisms

| Mechanism | Details & Cryptographic Posture | Code Reference | Status |
| :--- | :--- | :--- | :--- |
| **Local Operator Auth** | Passwords hashed using PBKDF2-SHA256 (`120,000` iterations, 16-byte CSPRNG salt). Accounts persist in PostgreSQL (`app_users`) or atomic `users_registry.json`. Fails closed when unconfigured (`No Auth accounts configured`). | `Tum.Siem.Infrastructure/Identity/AuthService.cs`, `AuthController.cs` | `IMPLEMENTED` |
| **Signing Key Strategy & Revocation** | Reads `Auth:SigningKey` or `TUM_AUTH_SECRET`; generates an ephemeral CSPRNG 256-bit HMAC key per process if unset. Durable JTI revocation (`auth_revoked_tokens`) persists across restarts for **`AuthService` session tokens** when PostgreSQL (`PostgresControlPlaneStore`) is configured; local JSON mode tracks revoked JTIs in RAM only. | `AuthService.cs`, `PostgresControlPlaneStore.cs` | `IMPLEMENTED` |
| **OAuth 2.0 PKCE + RS256 OIDC** | RFC 6749 Authorization Code + mandatory RFC 7636 S256 `code_verifier`, RS256 ID Tokens, `/.well-known/openid-configuration`, public JWKS (`/.well-known/jwks.json`), RFC 7009 token revocation *(note: `OidcProviderService` stores revoked RS256 JWT identifiers in-memory in `_revokedJtis`, not in PostgreSQL `auth_revoked_tokens`, so RS256 revocations reset on restart)*. | `OidcProviderService.cs`, `OAuth2OidcController.cs` | `IMPLEMENTED` |
| **External IdP SSO / OIDC Federation** | Configurable External SSO: when `AuthProtocol=OIDC` is selected (default for Google/Microsoft/Keycloak), performs OIDC discovery & ID-token verification; when **`AuthProtocol=OAuth2`** is selected (default for GitHub, optional for Google/Microsoft), skips OIDC discovery/ID-token validation and fetches user profile via configured `UserInfo` endpoints. | `OidcFederationService.cs`, `OidcFederationController.cs` | `IMPLEMENTED` |
| **Endpoint Agent Auth** | Enrollment issues one-time CSPRNG token; server stores only SHA-256 hash (`TokenHashHex`) and verifies `X-Agent-Token` in constant time. | `AgentFleetService.cs`, `AgentIngestController.cs` | `IMPLEMENTED` |

---

## 3. `[AllowAnonymous]` Endpoint Surface

Only explicitly public bootstrap, discovery, or agent-token routes carry `[AllowAnonymous]`:
- `AuthController.Login` (rate-limited `auth-endpoint-limit`)
- `OAuth2OidcController`: `openid-configuration`, `jwks.json`, `authorize`, `token`, `revoke` *(note: `userinfo` requires `[Authorize]`)*
- `OidcFederationController`: `providers`, `login`, `callback`
- `StatusController.GetStatus` (returns health/integrity summary; returns `NtpSynchronizedWith = null` rather than synthetic values)
- Agent telemetry ingestion routes (`AgentIngestController`, `AgentsController.Heartbeat`, and `EndpointDepthController` inventory/FIM snapshot ingest endpoints) which authenticate via `X-Agent-Token` hash verification and fail closed (`401`) on mismatch *(read routes in `FimController` require `[Authorize(Policy = "agents:read")]`)*.

All operational, hunting, compliance, log query, user/group administration, alert channel, AI config, and settings endpoints enforce `[Authorize]` + server-side `SiemPermissions` policies.
