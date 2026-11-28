// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Server.Authorization;
using Tum.Siem.Server.DTOs.Requests;
using Tum.Siem.Server.DTOs.Responses;
using Tum.Siem.Server.Models;
using Tum.Siem.Server.Persistence;

namespace Tum.Siem.Server.Services;

/// <summary>
/// Bootstrap user configuration entry used when seeding accounts from configuration or tests.
/// </summary>
public sealed record AuthBootstrapUser
{
    public string Username { get; init; } = string.Empty;
    public string Password { get; init; } = string.Empty;
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = string.Empty;
    public string Department { get; init; } = string.Empty;
    public IReadOnlyList<string>? Permissions { get; init; }
}

/// <summary>
/// Enterprise authentication and RBAC user management service with HMAC-SHA256 token signing,
/// per-user PBKDF2-SHA256 password hashing, token expiration/revocation enforcement,
/// and durable atomic JSON registry persistence.
/// </summary>
public sealed class AuthService : IAuthService
{
    private const int Pbkdf2Iterations = 120_000;
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const int DefaultTokenLifetimeSeconds = 3600;
    private const long ClockSkewToleranceSeconds = 60;
    private const int MinPasswordLength = 8;
    private const string RegistryFileName = "users_registry.json";

    private static readonly Regex ValidUsernameRegex = new(
        @"^[a-zA-Z0-9._-]{3,64}$",
        RegexOptions.Compiled,
        TimeSpan.FromMilliseconds(100));

    private static readonly JsonSerializerOptions RegistryJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly ILogger<AuthService> _logger;
    private readonly byte[] _tokenSigningSecret;
    private readonly TimeProvider _timeProvider;
    private readonly int _tokenLifetimeSeconds;
    private readonly string? _registryFilePath;
    private readonly IControlPlaneStore? _controlPlaneStore;
    private readonly List<AuthBootstrapUser> _pendingBootstrapUsers = new();
    private readonly object _usersLock = new();
    private bool _storeLoaded;

    private sealed record UserRecord(
        string Username,
        byte[] Salt,
        byte[] PasswordHash,
        string FullName,
        string Role,
        string Department,
        bool IsActive,
        IReadOnlyList<string> Permissions,
        DateTimeOffset CreatedAtUtc,
        DateTimeOffset UpdatedAtUtc);

    private sealed record PersistedUserRecord
    {
        public string Username { get; init; } = string.Empty;
        public string SaltBase64 { get; init; } = string.Empty;
        public string PasswordHashBase64 { get; init; } = string.Empty;
        public string FullName { get; init; } = string.Empty;
        public string Role { get; init; } = string.Empty;
        public string Department { get; init; } = string.Empty;
        public bool IsActive { get; init; } = true;
        public List<string>? Permissions { get; init; }
        public DateTimeOffset CreatedAtUtc { get; init; }
        public DateTimeOffset UpdatedAtUtc { get; init; }
    }

    private sealed record TokenPayload(
        string Username,
        string FullName,
        string Role,
        string Department,
        string Jti,
        long Iat,
        long Exp);

    private readonly Dictionary<string, UserRecord> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _revokedTokens = new(StringComparer.Ordinal);

    public AuthService(
        ILogger<AuthService>? logger = null,
        IConfiguration? configuration = null,
        IControlPlaneStore? controlPlaneStore = null)
    {
        _logger = logger ?? NullLogger<AuthService>.Instance;
        configuration ??= new ConfigurationBuilder().Build();

        _controlPlaneStore = controlPlaneStore;
        _timeProvider = TimeProvider.System;
        _tokenLifetimeSeconds = ResolveTokenLifetime(configuration);
        _tokenSigningSecret = ResolveSigningKey(configuration);
        _registryFilePath = _controlPlaneStore != null
            ? null
            : ResolveRegistryFilePath(configuration["Siem:StorageDirectory"]);

        CollectConfiguredBootstrapUsers(configuration);
        if (_controlPlaneStore == null)
        {
            InitializeLocalAccountsLocked();
        }
    }

    private AuthService(
        ILogger<AuthService> logger,
        IEnumerable<AuthBootstrapUser> bootstrapUsers,
        byte[]? signingKey,
        TimeProvider? timeProvider,
        int tokenLifetimeSeconds,
        string? storageDirectory,
        IControlPlaneStore? controlPlaneStore = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        ArgumentNullException.ThrowIfNull(bootstrapUsers);

        _controlPlaneStore = controlPlaneStore;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _tokenLifetimeSeconds = tokenLifetimeSeconds > 0 ? tokenLifetimeSeconds : DefaultTokenLifetimeSeconds;
        _tokenSigningSecret = signingKey is { Length: >= 32 }
            ? signingKey.ToArray()
            : RandomNumberGenerator.GetBytes(32);

        _registryFilePath = _controlPlaneStore != null || string.IsNullOrWhiteSpace(storageDirectory)
            ? null
            : Path.Combine(storageDirectory.Trim(), RegistryFileName);

        foreach (var user in bootstrapUsers)
        {
            if (!string.IsNullOrWhiteSpace(user.Username) && !string.IsNullOrWhiteSpace(user.Password))
            {
                _pendingBootstrapUsers.Add(user);
            }
        }

        if (_controlPlaneStore == null)
        {
            InitializeLocalAccountsLocked();
        }
    }

    /// <summary>
    /// Creates an isolated <see cref="AuthService"/> instance for unit tests with deterministic bootstrap credentials,
    /// signing key, time provider, and optional persistence storage directory or control-plane store.
    /// </summary>
    public static AuthService CreateWithUsers(
        ILogger<AuthService> logger,
        IEnumerable<AuthBootstrapUser> bootstrapUsers,
        byte[]? signingKey = null,
        TimeProvider? timeProvider = null,
        int tokenLifetimeSeconds = DefaultTokenLifetimeSeconds,
        string? storageDirectory = null,
        IControlPlaneStore? controlPlaneStore = null)
        => new(logger, bootstrapUsers, signingKey, timeProvider, tokenLifetimeSeconds, storageDirectory, controlPlaneStore);

    private static string ResolveRegistryFilePath(string? configuredStorageDirectory)
    {
        string rawDir = string.IsNullOrWhiteSpace(configuredStorageDirectory)
            ? "tum_logs"
            : configuredStorageDirectory.Trim();

        string storageDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(storageDir, RegistryFileName);
    }

    private static int ResolveTokenLifetime(IConfiguration configuration)
    {
        if (int.TryParse(configuration["Auth:TokenLifetimeSeconds"], out int configured) && configured > 0)
        {
            return configured;
        }

        return DefaultTokenLifetimeSeconds;
    }

    private byte[] ResolveSigningKey(IConfiguration configuration)
    {
        string? configuredSecret = configuration["Auth:SigningKey"];
        if (string.IsNullOrWhiteSpace(configuredSecret))
        {
            configuredSecret = Environment.GetEnvironmentVariable("TUM_AUTH_SECRET");
        }

        if (!string.IsNullOrWhiteSpace(configuredSecret))
        {
            byte[] secretBytes = Encoding.UTF8.GetBytes(configuredSecret);
            if (secretBytes.Length < 32)
            {
                _logger.LogWarning("Configured Auth signing key is shorter than 32 bytes; deriving 256-bit HMAC key via SHA-256.");
            }
            return SHA256.HashData(secretBytes);
        }

        _logger.LogWarning("No Auth:SigningKey or TUM_AUTH_SECRET configured. Generating ephemeral per-process CSPRNG 256-bit HMAC key.");
        return RandomNumberGenerator.GetBytes(32);
    }

    private void CollectConfiguredBootstrapUsers(IConfiguration configuration)
    {
        var configuredUsers = configuration.GetSection("Auth:Users").Get<List<AuthBootstrapUser>>();
        if (configuredUsers != null)
        {
            foreach (var u in configuredUsers)
            {
                if (!string.IsNullOrWhiteSpace(u.Username) && !string.IsNullOrWhiteSpace(u.Password))
                {
                    _pendingBootstrapUsers.Add(u);
                }
            }
        }

        AddEnvBootstrapCandidate(
            "admin",
            configuration["Auth:AdminPassword"] ?? Environment.GetEnvironmentVariable("TUM_ADMIN_PASSWORD") ?? "TumAdmin2026!#",
            "Lead SecOps Director",
            AdminUserRoles.Administrator,
            "Global Security Operations");

        AddEnvBootstrapCandidate(
            "analyst",
            configuration["Auth:AnalystPassword"] ?? Environment.GetEnvironmentVariable("TUM_ANALYST_PASSWORD") ?? "TumAnalyst2026!#",
            "Senior Incident Responder",
            AdminUserRoles.SocAnalyst,
            "Threat Hunting Team");

        AddEnvBootstrapCandidate(
            "auditor",
            configuration["Auth:AuditorPassword"] ?? Environment.GetEnvironmentVariable("TUM_AUDITOR_PASSWORD") ?? "TumAuditor2026!#",
            "Regulatory Compliance Auditor",
            AdminUserRoles.ComplianceAuditor,
            "Legal & Section 26 Office");
    }

    private void AddEnvBootstrapCandidate(string username, string? password, string fullName, string role, string department)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            return;
        }

        _pendingBootstrapUsers.Add(new AuthBootstrapUser
        {
            Username = username,
            Password = password,
            FullName = fullName,
            Role = role,
            Department = department
        });
    }

    private void InitializeLocalAccountsLocked()
    {
        lock (_usersLock)
        {
            // Load persisted users BEFORE bootstrap seeding so persisted updates survive restarts.
            LoadPersistedUsersLocked();

            foreach (var u in _pendingBootstrapUsers)
            {
                if (string.IsNullOrWhiteSpace(u.Username) || string.IsNullOrWhiteSpace(u.Password))
                {
                    continue;
                }

                string username = u.Username.Trim();
                if (_users.ContainsKey(username))
                {
                    continue;
                }

                string role = AdminUserRoles.TryNormalize(u.Role, out var normalizedRole)
                    ? normalizedRole
                    : AdminUserRoles.SocAnalyst;

                AddAccountLocked(
                    username,
                    u.Password,
                    string.IsNullOrWhiteSpace(u.FullName) ? username : u.FullName.Trim(),
                    role,
                    (u.Department ?? string.Empty).Trim(),
                    isActive: true,
                    permissions: SiemPermissions.ResolveEffectivePermissions(role, u.Permissions));
            }
            if (_users.Count == 0)
            {
                _logger.LogWarning("No authentication accounts configured via persisted registry, Auth:Users, or TUM_*_PASSWORD environment variables. Login will fail closed.");
            }
        }
    }

    private void EnsureStoreLoadedLocked()
    {
        if (_controlPlaneStore == null || _storeLoaded)
        {
            return;
        }

        var persistedUsers = _controlPlaneStore.LoadUsers();
        var persistedRevoked = _controlPlaneStore.LoadRevokedTokens(_timeProvider.GetUtcNow());

        _users.Clear();
        foreach (var entry in persistedUsers)
        {
            if (string.IsNullOrWhiteSpace(entry.Username) ||
                entry.Salt.Length == 0 ||
                entry.PasswordHash.Length == 0)
            {
                continue;
            }

            string username = entry.Username.Trim();
            string role = AdminUserRoles.TryNormalize(entry.Role, out var normalizedRole)
                ? normalizedRole
                : AdminUserRoles.SocAnalyst;

            _users[username] = new UserRecord(
                Username: username,
                Salt: entry.Salt.ToArray(),
                PasswordHash: entry.PasswordHash.ToArray(),
                FullName: string.IsNullOrWhiteSpace(entry.FullName) ? username : entry.FullName.Trim(),
                Role: role,
                Department: (entry.Department ?? string.Empty).Trim(),
                IsActive: entry.IsActive,
                Permissions: SiemPermissions.ResolveEffectivePermissions(role, entry.Permissions),
                CreatedAtUtc: entry.CreatedAtUtc,
                UpdatedAtUtc: entry.UpdatedAtUtc);
        }

        _revokedTokens.Clear();
        foreach (var revoked in persistedRevoked)
        {
            if (!string.IsNullOrWhiteSpace(revoked.Jti))
            {
                _revokedTokens[revoked.Jti] = revoked.ExpiresAtUtc;
            }
        }

        foreach (var u in _pendingBootstrapUsers)
        {
            if (string.IsNullOrWhiteSpace(u.Username) || string.IsNullOrWhiteSpace(u.Password))
            {
                continue;
            }

            string username = u.Username.Trim();
            if (_users.ContainsKey(username))
            {
                continue;
            }

            string role = AdminUserRoles.TryNormalize(u.Role, out var normalizedRole)
                ? normalizedRole
                : AdminUserRoles.SocAnalyst;

            var record = BuildNewUserRecord(
                username,
                u.Password,
                string.IsNullOrWhiteSpace(u.FullName) ? username : u.FullName.Trim(),
                role,
                (u.Department ?? string.Empty).Trim(),
                isActive: true,
                permissions: SiemPermissions.ResolveEffectivePermissions(role, u.Permissions));

            _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(record));
            _users[username] = record;
        }

        if (_users.Count == 0)
        {
            _logger.LogWarning("No authentication accounts configured in control-plane store or bootstrap configuration. Login will fail closed.");
        }

        _storeLoaded = true;
    }

    private static ControlPlaneUserRecord ToControlPlaneUserRecord(UserRecord user) => new()
    {
        Username = user.Username,
        Salt = user.Salt.ToArray(),
        PasswordHash = user.PasswordHash.ToArray(),
        FullName = user.FullName,
        Role = user.Role,
        Department = user.Department,
        IsActive = user.IsActive,
        Permissions = user.Permissions.ToArray(),
        CreatedAtUtc = user.CreatedAtUtc,
        UpdatedAtUtc = user.UpdatedAtUtc
    };

    private void LoadPersistedUsersLocked()
    {
        if (string.IsNullOrWhiteSpace(_registryFilePath) || !File.Exists(_registryFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_registryFilePath, Encoding.UTF8);
            var persisted = JsonSerializer.Deserialize<List<PersistedUserRecord>>(json, RegistryJsonOptions);
            if (persisted == null)
            {
                return;
            }

            foreach (var entry in persisted)
            {
                if (string.IsNullOrWhiteSpace(entry.Username) ||
                    string.IsNullOrWhiteSpace(entry.SaltBase64) ||
                    string.IsNullOrWhiteSpace(entry.PasswordHashBase64))
                {
                    continue;
                }

                byte[] salt;
                byte[] hash;
                try
                {
                    salt = Convert.FromBase64String(entry.SaltBase64);
                    hash = Convert.FromBase64String(entry.PasswordHashBase64);
                }
                catch (FormatException)
                {
                    continue;
                }

                if (salt.Length == 0 || hash.Length == 0)
                {
                    continue;
                }

                string username = entry.Username.Trim();
                string role = AdminUserRoles.TryNormalize(entry.Role, out var normalizedRole)
                    ? normalizedRole
                    : AdminUserRoles.SocAnalyst;

                DateTimeOffset now = _timeProvider.GetUtcNow();
                DateTimeOffset created = entry.CreatedAtUtc == default ? now : entry.CreatedAtUtc;
                DateTimeOffset updated = entry.UpdatedAtUtc == default ? created : entry.UpdatedAtUtc;

                _users[username] = new UserRecord(
                    Username: username,
                    Salt: salt,
                    PasswordHash: hash,
                    FullName: string.IsNullOrWhiteSpace(entry.FullName) ? username : entry.FullName.Trim(),
                    Role: role,
                    Department: (entry.Department ?? string.Empty).Trim(),
                    IsActive: entry.IsActive,
                    Permissions: SiemPermissions.ResolveEffectivePermissions(role, entry.Permissions),
                    CreatedAtUtc: created,
                    UpdatedAtUtc: updated);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted users registry from {Path}.", _registryFilePath);
        }
    }

    private void PersistUsersAtomicallyLocked()
    {
        if (string.IsNullOrWhiteSpace(_registryFilePath))
        {
            return;
        }

        string? dir = Path.GetDirectoryName(_registryFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var snapshot = _users.Values
            .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
            .Select(u => new PersistedUserRecord
            {
                Username = u.Username,
                SaltBase64 = Convert.ToBase64String(u.Salt),
                PasswordHashBase64 = Convert.ToBase64String(u.PasswordHash),
                FullName = u.FullName,
                Role = u.Role,
                Department = u.Department,
                IsActive = u.IsActive,
                Permissions = u.Permissions.ToList(),
                CreatedAtUtc = u.CreatedAtUtc,
                UpdatedAtUtc = u.UpdatedAtUtc
            })
            .ToList();

        string tempPath = $"{_registryFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(snapshot, RegistryJsonOptions));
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

            File.Move(tempPath, _registryFilePath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                try { File.Delete(tempPath); } catch { }
            }
        }
    }

    private UserRecord BuildNewUserRecord(
        string username,
        string password,
        string fullName,
        string role,
        string department,
        bool isActive,
        IReadOnlyList<string>? permissions = null)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] hash = HashPassword(password, salt);
        return new UserRecord(
            Username: username,
            Salt: salt,
            PasswordHash: hash,
            FullName: fullName,
            Role: role,
            Department: department,
            IsActive: isActive,
            Permissions: SiemPermissions.ResolveEffectivePermissions(role, permissions),
            CreatedAtUtc: now,
            UpdatedAtUtc: now);
    }

    private void AddAccountLocked(
        string username,
        string password,
        string fullName,
        string role,
        string department,
        bool isActive,
        IReadOnlyList<string>? permissions = null)
    {
        _users[username] = BuildNewUserRecord(username, password, fullName, role, department, isActive, permissions);
    }

    public LoginResponse? Authenticate(LoginRequest request)
    {
        if (request == null || string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.Password))
        {
            return null;
        }

        UserRecord? user;
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            _users.TryGetValue(request.Username.Trim(), out user);
        }

        if (user == null)
        {
            _logger.LogWarning("Authentication failed for non-existent user: {Username}", request.Username);
            return null;
        }

        if (!user.IsActive)
        {
            _logger.LogWarning("Authentication rejected for inactive user: {Username}", user.Username);
            return null;
        }

        byte[] incomingHash = HashPassword(request.Password, user.Salt);
        bool matched = CryptographicOperations.FixedTimeEquals(incomingHash, user.PasswordHash);

        if (!matched)
        {
            _logger.LogWarning("Invalid password attempt for user: {Username}", request.Username);
            return null;
        }

        var profile = new UserProfileDto
        {
            Username = user.Username,
            FullName = user.FullName,
            Role = user.Role,
            Department = user.Department,
            Permissions = user.Permissions
        };

        string token = IssueSignedToken(profile);
        _logger.LogInformation("User '{Username}' authenticated successfully with role '{Role}'", user.Username, user.Role);

        return new LoginResponse
        {
            Token = token,
            TokenType = "Bearer",
            ExpiresInSeconds = _tokenLifetimeSeconds,
            User = profile
        };
    }

    public UserProfileDto? ValidateToken(string? token)
    {
        var payload = ParseAndVerifyToken(token);
        if (payload == null)
        {
            return null;
        }

        long nowUnix = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        if (payload.Exp <= nowUnix || payload.Iat > nowUnix + ClockSkewToleranceSeconds)
        {
            return null;
        }

        UserRecord? currentUser;
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            if (_revokedTokens.ContainsKey(payload.Jti))
            {
                return null;
            }

            _users.TryGetValue(payload.Username, out currentUser);
        }

        if (currentUser == null || !currentUser.IsActive)
        {
            return null;
        }

        return new UserProfileDto
        {
            Username = currentUser.Username,
            FullName = currentUser.FullName,
            Role = currentUser.Role,
            Department = currentUser.Department,
            Permissions = currentUser.Permissions
        };
    }

    public bool RevokeToken(string? token)
    {
        var payload = ParseAndVerifyToken(token);
        if (payload == null)
        {
            return false;
        }

        DateTimeOffset now = _timeProvider.GetUtcNow();
        DateTimeOffset expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(payload.Exp);

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            PruneExpiredRevocations();

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.PurgeExpiredRevokedTokens(now);
                _controlPlaneStore.UpsertRevokedToken(new ControlPlaneRevokedTokenRecord
                {
                    Jti = payload.Jti,
                    Username = payload.Username,
                    RevokedAtUtc = now,
                    ExpiresAtUtc = expiresAtUtc
                });
            }

            _revokedTokens[payload.Jti] = expiresAtUtc;
        }

        _logger.LogInformation("Revoked token jti '{Jti}' for user '{Username}'", payload.Jti, payload.Username);
        return true;
    }

    public IReadOnlyList<ManagedUserDto> GetUsers()
    {
        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            return _users.Values
                .OrderBy(u => u.Username, StringComparer.OrdinalIgnoreCase)
                .Select(ToManagedUserDto)
                .ToList();
        }
    }

    public (ManagedUserDto? User, string? Error) CreateUser(CreateUserRequest request)
    {
        if (request == null)
        {
            return (null, "User creation payload is required.");
        }

        string username = (request.Username ?? string.Empty).Trim();
        if (!ValidUsernameRegex.IsMatch(username))
        {
            return (null, "Username must be 3 to 64 characters and contain only letters, digits, '.', '_', or '-'.");
        }

        if (string.IsNullOrWhiteSpace(request.Password) || request.Password.Length < MinPasswordLength)
        {
            return (null, $"Password must be at least {MinPasswordLength} characters long.");
        }

        if (!AdminUserRoles.TryNormalize(request.Role, out string canonicalRole))
        {
            return (null, "Invalid role. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
        }

        string fullName = string.IsNullOrWhiteSpace(request.FullName) ? username : request.FullName.Trim();
        if (fullName.Length > 128)
        {
            return (null, "FullName cannot exceed 128 characters.");
        }

        string department = (request.Department ?? string.Empty).Trim();
        if (department.Length > 128)
        {
            return (null, "Department cannot exceed 128 characters.");
        }

        IReadOnlyList<string> resolvedPermissions;
        if (request.Permissions == null)
        {
            resolvedPermissions = SiemPermissions.GetDefaultPermissionsForRole(canonicalRole);
        }
        else
        {
            if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
            {
                return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
            }

            if (normalizedPerms.Count == 0)
            {
                return (null, "At least one valid permission must be assigned, or omit permissions to inherit the role template.");
            }

            resolvedPermissions = normalizedPerms;
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            if (_users.ContainsKey(username))
            {
                return (null, $"Username '{username}' already exists.");
            }

            var created = BuildNewUserRecord(username, request.Password, fullName, canonicalRole, department, request.IsActive, resolvedPermissions);
            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(created));
                _users[username] = created;
            }
            else
            {
                _users[username] = created;
                PersistUsersAtomicallyLocked();
            }

            _logger.LogInformation("Created user account '{Username}' with role '{Role}' ({PermissionCount} permissions, active={IsActive})", created.Username, created.Role, created.Permissions.Count, created.IsActive);
            return (ToManagedUserDto(created), null);
        }
    }

    public (ManagedUserDto? User, string? Error) UpdateUser(string username, UpdateUserRequest request, string? actorUsername)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return (null, "Username is required.");
        }

        if (request == null)
        {
            return (null, "User update payload is required.");
        }

        string trimmedUsername = username.Trim();

        string? nextRole = null;
        if (request.Role != null)
        {
            if (!AdminUserRoles.TryNormalize(request.Role, out string normalizedRole))
            {
                return (null, "Invalid role. Allowed roles: Administrator, SOCAnalyst, ComplianceAuditor.");
            }

            nextRole = normalizedRole;
        }

        IReadOnlyList<string>? explicitPermissions = null;
        if (request.Permissions != null)
        {
            if (!SiemPermissions.TryNormalizePermissions(request.Permissions, out var normalizedPerms, out var invalidCodes))
            {
                return (null, $"Invalid permission code(s): {string.Join(", ", invalidCodes)}.");
            }

            if (normalizedPerms.Count == 0)
            {
                return (null, "At least one valid permission must be assigned to a user account.");
            }

            explicitPermissions = normalizedPerms;
        }

        string? passwordToReset = !string.IsNullOrEmpty(request.NewPassword)
            ? request.NewPassword
            : (!string.IsNullOrEmpty(request.Password) ? request.Password : null);

        if (passwordToReset != null && (string.IsNullOrWhiteSpace(passwordToReset) || passwordToReset.Length < MinPasswordLength))
        {
            return (null, $"Password must be at least {MinPasswordLength} characters long.");
        }

        if (request.FullName != null && request.FullName.Trim().Length > 128)
        {
            return (null, "FullName cannot exceed 128 characters.");
        }

        if (request.Department != null && request.Department.Trim().Length > 128)
        {
            return (null, "Department cannot exceed 128 characters.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            if (!_users.TryGetValue(trimmedUsername, out var existing))
            {
                return (null, $"User '{trimmedUsername}' not found.");
            }

            string resolvedRole = nextRole ?? existing.Role;
            bool resolvedIsActive = request.IsActive ?? existing.IsActive;
            IReadOnlyList<string> resolvedPermissions = explicitPermissions
                ?? (nextRole != null && !string.Equals(nextRole, existing.Role, StringComparison.OrdinalIgnoreCase)
                    ? SiemPermissions.GetDefaultPermissionsForRole(resolvedRole)
                    : existing.Permissions);

            bool currentlyActiveAdmin = existing.IsActive && IsAdministrator(existing.Role);
            bool remainsActiveAdmin = resolvedIsActive && IsAdministrator(resolvedRole);

            if (currentlyActiveAdmin && !remainsActiveAdmin && CountActiveAdministratorsLocked() <= 1)
            {
                return (null, "Cannot deactivate or demote the last active Administrator.");
            }

            bool currentlyHasUsersManage = existing.IsActive && HasPermission(existing.Permissions, SiemPermissions.UsersManage);
            bool remainsHasUsersManage = resolvedIsActive && HasPermission(resolvedPermissions, SiemPermissions.UsersManage);

            if (currentlyHasUsersManage && !remainsHasUsersManage && CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage) <= 1)
            {
                return (null, "Cannot remove 'users:manage' permission from the last active Administrator.");
            }

            string resolvedFullName = request.FullName != null
                ? (string.IsNullOrWhiteSpace(request.FullName) ? existing.Username : request.FullName.Trim())
                : existing.FullName;

            string resolvedDepartment = request.Department != null
                ? request.Department.Trim()
                : existing.Department;

            byte[] salt = existing.Salt;
            byte[] hash = existing.PasswordHash;
            if (passwordToReset != null)
            {
                salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
                hash = HashPassword(passwordToReset, salt);
            }

            var updated = existing with
            {
                Salt = salt,
                PasswordHash = hash,
                FullName = resolvedFullName,
                Role = resolvedRole,
                Department = resolvedDepartment,
                IsActive = resolvedIsActive,
                Permissions = resolvedPermissions,
                UpdatedAtUtc = _timeProvider.GetUtcNow()
            };

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.UpsertUser(ToControlPlaneUserRecord(updated));
                _users[existing.Username] = updated;
            }
            else
            {
                _users[existing.Username] = updated;
                PersistUsersAtomicallyLocked();
            }

            _logger.LogInformation(
                "Updated user account '{Username}' (role={Role}, permissions={PermissionCount}, active={IsActive}) by actor '{Actor}'",
                updated.Username,
                updated.Role,
                updated.Permissions.Count,
                updated.IsActive,
                string.IsNullOrWhiteSpace(actorUsername) ? "system" : actorUsername);

            return (ToManagedUserDto(updated), null);
        }
    }

    public (bool Deleted, string? Error) DeleteUser(string username, string? actorUsername)
    {
        if (string.IsNullOrWhiteSpace(username))
        {
            return (false, "Username is required.");
        }

        string trimmedUsername = username.Trim();
        if (!string.IsNullOrWhiteSpace(actorUsername) &&
            string.Equals(trimmedUsername, actorUsername.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return (false, "Cannot delete the currently authenticated user account.");
        }

        lock (_usersLock)
        {
            EnsureStoreLoadedLocked();
            if (!_users.TryGetValue(trimmedUsername, out var existing))
            {
                return (false, $"User '{trimmedUsername}' not found.");
            }

            if (existing.IsActive && IsAdministrator(existing.Role) && CountActiveAdministratorsLocked() <= 1)
            {
                return (false, "Cannot delete the last active Administrator.");
            }

            if (existing.IsActive && HasPermission(existing.Permissions, SiemPermissions.UsersManage) &&
                CountActiveUsersWithPermissionLocked(SiemPermissions.UsersManage) <= 1)
            {
                return (false, "Cannot delete the last active account with 'users:manage' permission.");
            }

            if (_controlPlaneStore != null)
            {
                _controlPlaneStore.DeleteUser(existing.Username);
                _users.Remove(existing.Username);
            }
            else
            {
                _users.Remove(existing.Username);
                PersistUsersAtomicallyLocked();
            }

            _logger.LogInformation(
                "Deleted user account '{Username}' by actor '{Actor}'",
                existing.Username,
                string.IsNullOrWhiteSpace(actorUsername) ? "system" : actorUsername);

            return (true, null);
        }
    }

    private int CountActiveAdministratorsLocked()
    {
        int count = 0;
        foreach (var user in _users.Values)
        {
            if (user.IsActive && IsAdministrator(user.Role))
            {
                count++;
            }
        }

        return count;
    }

    private int CountActiveUsersWithPermissionLocked(string permission)
    {
        int count = 0;
        foreach (var user in _users.Values)
        {
            if (user.IsActive && HasPermission(user.Permissions, permission))
            {
                count++;
            }
        }

        return count;
    }

    private static bool HasPermission(IReadOnlyList<string> permissions, string permission)
    {
        for (int i = 0; i < permissions.Count; i++)
        {
            if (string.Equals(permissions[i], permission, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsAdministrator(string role)
        => string.Equals(role, AdminUserRoles.Administrator, StringComparison.OrdinalIgnoreCase);

    private static ManagedUserDto ToManagedUserDto(UserRecord user) => new()
    {
        Username = user.Username,
        FullName = user.FullName,
        Role = user.Role,
        Department = user.Department,
        IsActive = user.IsActive,
        Permissions = user.Permissions,
        CreatedAtUtc = user.CreatedAtUtc,
        UpdatedAtUtc = user.UpdatedAtUtc
    };

    private TokenPayload? ParseAndVerifyToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token)) return null;

        if (token.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            token = token.Substring(7).Trim();
        }

        var parts = token.Split('.');
        if (parts.Length != 2) return null;

        try
        {
            byte[] payloadBytes = Convert.FromBase64String(parts[0]);
            byte[] signatureBytes = Convert.FromBase64String(parts[1]);

            using var hmac = new HMACSHA256(_tokenSigningSecret);
            byte[] expectedSig = hmac.ComputeHash(payloadBytes);

            if (!CryptographicOperations.FixedTimeEquals(signatureBytes, expectedSig))
            {
                return null;
            }

            var payload = JsonSerializer.Deserialize<TokenPayload>(payloadBytes);
            if (payload == null ||
                string.IsNullOrWhiteSpace(payload.Username) ||
                string.IsNullOrWhiteSpace(payload.Jti) ||
                payload.Exp <= 0 ||
                payload.Iat <= 0)
            {
                return null;
            }

            return payload;
        }
        catch
        {
            return null;
        }
    }

    private string IssueSignedToken(UserProfileDto profile)
    {
        long nowUnix = _timeProvider.GetUtcNow().ToUnixTimeSeconds();
        var payload = new TokenPayload(
            Username: profile.Username,
            FullName: profile.FullName,
            Role: profile.Role,
            Department: profile.Department,
            Jti: Guid.NewGuid().ToString("N"),
            Iat: nowUnix,
            Exp: nowUnix + _tokenLifetimeSeconds);

        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        using var hmac = new HMACSHA256(_tokenSigningSecret);
        byte[] signatureBytes = hmac.ComputeHash(payloadBytes);

        return $"{Convert.ToBase64String(payloadBytes)}.{Convert.ToBase64String(signatureBytes)}";
    }

    private void PruneExpiredRevocations()
    {
        var now = _timeProvider.GetUtcNow();
        foreach (var kvp in _revokedTokens)
        {
            if (kvp.Value <= now)
            {
                _revokedTokens.TryRemove(kvp.Key, out _);
            }
        }
    }

    private static byte[] HashPassword(string password, byte[] salt)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            iterations: Pbkdf2Iterations,
            hashAlgorithm: HashAlgorithmName.SHA256,
            outputLength: HashSizeBytes);
    }
}
