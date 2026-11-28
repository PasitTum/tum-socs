// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Configuration;
using Tum.Siem.Server.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// Runtime SIEM system settings inspection and administrator update endpoints
/// with Thai CCA Sec 26 retention invariants and atomic JSON persistence.
/// </summary>
[Authorize]
[ApiController]
[Route("api/settings")]
[Produces("application/json")]
public sealed class SettingsController : ControllerBase
{
    private const string SettingsFileName = "system_settings.json";
    private const int MinWormRetentionDays = 90;
    private const int MaxWormRetentionDays = 3650;
    private const double MinAlertRiskThreshold = 10.0;
    private const double MaxAlertRiskThreshold = 100.0;

    private static readonly object SettingsLock = new();

    private static readonly JsonSerializerOptions IndentedJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private sealed record PersistedSystemSettings
    {
        public string? ApplicationName { get; init; }
        public string? Environment { get; init; }
        public double? AlertRiskThreshold { get; init; }
        public bool? EnableAutoPiiMasking { get; init; }
        public bool? EnableThreatDetection { get; init; }
        public bool? EnableMerkleChaining { get; init; }
        public int? WormRetentionDays { get; init; }
        public string? NtpServerHost { get; init; }
        public string? DefenseMode { get; init; }
        public string[]? CorsOrigins { get; init; }
        public DateTimeOffset? UpdatedAtUtc { get; init; }
    }

    private readonly TumLogOptions _tumLogOptions;
    private readonly SiemServerOptions _siemOptions;
    private readonly ILogger<SettingsController> _logger;
    private readonly string _settingsFilePath;

    public SettingsController(
        TumLogOptions tumLogOptions,
        IOptions<SiemServerOptions> siemOptions,
        ILogger<SettingsController>? logger = null)
    {
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _siemOptions = siemOptions?.Value ?? throw new ArgumentNullException(nameof(siemOptions));
        _logger = logger ?? NullLogger<SettingsController>.Instance;
        _settingsFilePath = ResolveSettingsFilePath(_tumLogOptions.StorageDirectory, _siemOptions.StorageDirectory);
    }

    /// <summary>
    /// Retrieves current runtime SIEM system configuration.
    /// </summary>
    [Authorize]
    [HttpGet("system")]
    [ProducesResponseType(typeof(SystemSettingsDto), StatusCodes.Status200OK)]
    public IActionResult GetSystemSettings()
    {
        lock (SettingsLock)
        {
            DateTimeOffset? updatedAt = ApplyPersistedSettingsIfPresentLocked();
            return Ok(BuildDto(updatedAt));
        }
    }

    /// <summary>
    /// Validates, applies to live runtime options, and atomically persists SIEM system settings (Admin only).
    /// </summary>
    [Authorize(Roles = "Admin")]
    [HttpPut("system")]
    [ProducesResponseType(typeof(SystemSettingsDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult UpdateSystemSettings([FromBody] UpdateSystemSettingsRequest? request)
    {
        if (request == null)
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid System Settings Payload",
                Detail = "System settings update payload is required.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.WormRetentionDays.HasValue &&
            (request.WormRetentionDays.Value < MinWormRetentionDays || request.WormRetentionDays.Value > MaxWormRetentionDays))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid WORM Retention Policy",
                Detail = $"WormRetentionDays must be between {MinWormRetentionDays} (Thai CCA Sec 26 minimum) and {MaxWormRetentionDays} days.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        if (request.AlertRiskThreshold.HasValue &&
            (double.IsNaN(request.AlertRiskThreshold.Value) ||
             double.IsInfinity(request.AlertRiskThreshold.Value) ||
             request.AlertRiskThreshold.Value < MinAlertRiskThreshold ||
             request.AlertRiskThreshold.Value > MaxAlertRiskThreshold))
        {
            return BadRequest(new ProblemDetails
            {
                Title = "Invalid Alert Risk Threshold",
                Detail = $"AlertRiskThreshold must be between {MinAlertRiskThreshold:F0} and {MaxAlertRiskThreshold:F0}.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        ThreatDefenseMode? parsedDefenseMode = null;
        if (request.DefenseMode != null)
        {
            if (!TryParseDefenseMode(request.DefenseMode, out var mode))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Defense Mode",
                    Detail = "DefenseMode must be one of: AuditOnly, ActiveBlock, Disabled.",
                    Status = StatusCodes.Status400BadRequest
                });
            }

            parsedDefenseMode = mode;
        }

        string? nextAppName = null;
        if (request.ApplicationName != null)
        {
            nextAppName = request.ApplicationName.Trim();
            if (string.IsNullOrWhiteSpace(nextAppName) || nextAppName.Length > 128)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Application Name",
                    Detail = "ApplicationName must be between 1 and 128 characters.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string? nextEnvironment = null;
        if (request.Environment != null)
        {
            nextEnvironment = request.Environment.Trim();
            if (string.IsNullOrWhiteSpace(nextEnvironment) || nextEnvironment.Length > 64)
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid Environment",
                    Detail = "Environment must be between 1 and 64 characters.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string? nextNtpHost = null;
        if (request.NtpServerHost != null)
        {
            nextNtpHost = request.NtpServerHost.Trim();
            if (string.IsNullOrWhiteSpace(nextNtpHost) || nextNtpHost.Length > 253 || nextNtpHost.Any(char.IsWhiteSpace))
            {
                return BadRequest(new ProblemDetails
                {
                    Title = "Invalid NTP Server Host",
                    Detail = "NtpServerHost must be a non-empty hostname without whitespace.",
                    Status = StatusCodes.Status400BadRequest
                });
            }
        }

        string[]? normalizedCorsOrigins = null;
        if (request.CorsOrigins != null)
        {
            var validatedOrigins = new System.Collections.Generic.List<string>();
            foreach (var rawOrigin in request.CorsOrigins)
            {
                if (string.IsNullOrWhiteSpace(rawOrigin))
                {
                    continue;
                }

                string trimmed = rawOrigin.Trim().TrimEnd('/');
                if (string.Equals(trimmed, "*", StringComparison.Ordinal) ||
                    !Uri.TryCreate(trimmed, UriKind.Absolute, out var originUri) ||
                    (!string.Equals(originUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                     !string.Equals(originUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
                {
                    return BadRequest(new ProblemDetails
                    {
                        Title = "Invalid CORS Origin",
                        Detail = $"CORS origin '{rawOrigin}' must be an explicit http:// or https:// origin (wildcards are prohibited).",
                        Status = StatusCodes.Status400BadRequest
                    });
                }

                validatedOrigins.Add(trimmed);
            }

            normalizedCorsOrigins = validatedOrigins
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
        }

        lock (SettingsLock)
        {
            // Ensure any prior persisted values are loaded before merging partial updates.
            ApplyPersistedSettingsIfPresentLocked();

            if (nextAppName != null)
            {
                _tumLogOptions.ApplicationName = nextAppName;
                _siemOptions.ApplicationName = nextAppName;
            }

            if (nextEnvironment != null)
            {
                _tumLogOptions.Environment = nextEnvironment;
                _siemOptions.Environment = nextEnvironment;
            }

            if (request.AlertRiskThreshold.HasValue)
            {
                _siemOptions.AlertRiskThreshold = request.AlertRiskThreshold.Value;
            }

            if (request.EnableAutoPiiMasking.HasValue)
            {
                _tumLogOptions.EnableAutoPiiMasking = request.EnableAutoPiiMasking.Value;
                _siemOptions.EnableAutoPiiMasking = request.EnableAutoPiiMasking.Value;
            }

            if (request.EnableThreatDetection.HasValue)
            {
                _tumLogOptions.EnableThreatDetection = request.EnableThreatDetection.Value;
                _siemOptions.EnableThreatDetection = request.EnableThreatDetection.Value;
            }

            if (request.EnableMerkleChaining.HasValue)
            {
                _tumLogOptions.EnableMerkleChaining = request.EnableMerkleChaining.Value;
                _siemOptions.EnableMerkleChaining = request.EnableMerkleChaining.Value;
            }

            if (request.WormRetentionDays.HasValue)
            {
                _tumLogOptions.WormRetentionDays = request.WormRetentionDays.Value;
                _siemOptions.WormRetentionDays = request.WormRetentionDays.Value;
            }

            if (nextNtpHost != null)
            {
                _tumLogOptions.NtpServerHost = nextNtpHost;
                _siemOptions.NtpServerHost = nextNtpHost;
            }

            if (parsedDefenseMode.HasValue)
            {
                _tumLogOptions.DefenseMode = parsedDefenseMode.Value;
            }

            if (normalizedCorsOrigins != null)
            {
                _siemOptions.CorsOrigins = normalizedCorsOrigins;
            }

            DateTimeOffset updatedAt = DateTimeOffset.UtcNow;
            var persisted = new PersistedSystemSettings
            {
                ApplicationName = _tumLogOptions.ApplicationName,
                Environment = _tumLogOptions.Environment,
                AlertRiskThreshold = _siemOptions.AlertRiskThreshold,
                EnableAutoPiiMasking = _tumLogOptions.EnableAutoPiiMasking,
                EnableThreatDetection = _tumLogOptions.EnableThreatDetection,
                EnableMerkleChaining = _tumLogOptions.EnableMerkleChaining,
                WormRetentionDays = _tumLogOptions.WormRetentionDays,
                NtpServerHost = _tumLogOptions.NtpServerHost,
                DefenseMode = _tumLogOptions.DefenseMode.ToString(),
                CorsOrigins = _siemOptions.CorsOrigins ?? Array.Empty<string>(),
                UpdatedAtUtc = updatedAt
            };

            PersistSettingsAtomicallyLocked(persisted);

            _logger.LogInformation(
                "System settings updated: wormRetentionDays={RetentionDays}, alertRiskThreshold={RiskThreshold}, defenseMode={DefenseMode}",
                _tumLogOptions.WormRetentionDays,
                _siemOptions.AlertRiskThreshold,
                _tumLogOptions.DefenseMode);

            return Ok(BuildDto(updatedAt));
        }
    }

    private SystemSettingsDto BuildDto(DateTimeOffset? updatedAtUtc) => new()
    {
        ApplicationName = _tumLogOptions.ApplicationName,
        Environment = _tumLogOptions.Environment,
        AlertRiskThreshold = _siemOptions.AlertRiskThreshold,
        EnableAutoPiiMasking = _tumLogOptions.EnableAutoPiiMasking,
        EnableThreatDetection = _tumLogOptions.EnableThreatDetection,
        EnableMerkleChaining = _tumLogOptions.EnableMerkleChaining,
        WormRetentionDays = _tumLogOptions.WormRetentionDays,
        NtpServerHost = _tumLogOptions.NtpServerHost,
        DefenseMode = _tumLogOptions.DefenseMode.ToString(),
        CorsOrigins = _siemOptions.CorsOrigins ?? Array.Empty<string>(),
        UpdatedAtUtc = updatedAtUtc
    };

    private static bool TryParseDefenseMode(string raw, out ThreatDefenseMode mode)
    {
        string trimmed = raw.Trim();
        if (string.IsNullOrWhiteSpace(trimmed) || int.TryParse(trimmed, out _))
        {
            mode = default;
            return false;
        }

        return Enum.TryParse(trimmed, ignoreCase: true, out mode) && Enum.IsDefined(typeof(ThreatDefenseMode), mode);
    }

    private static string ResolveSettingsFilePath(string? tumStorageDir, string? siemStorageDir)
    {
        string rawDir = !string.IsNullOrWhiteSpace(tumStorageDir)
            ? tumStorageDir.Trim()
            : (!string.IsNullOrWhiteSpace(siemStorageDir) ? siemStorageDir.Trim() : "tum_logs");

        string fullDir = Path.IsPathRooted(rawDir)
            ? rawDir
            : Path.Combine(AppContext.BaseDirectory, rawDir);

        return Path.Combine(fullDir, SettingsFileName);
    }

    private DateTimeOffset? ApplyPersistedSettingsIfPresentLocked()
    {
        if (!System.IO.File.Exists(_settingsFilePath))
        {
            return null;
        }

        try
        {
            string json = System.IO.File.ReadAllText(_settingsFilePath, Encoding.UTF8);
            var persisted = JsonSerializer.Deserialize<PersistedSystemSettings>(json, IndentedJsonOptions);
            if (persisted == null)
            {
                return null;
            }

            if (!string.IsNullOrWhiteSpace(persisted.ApplicationName))
            {
                _tumLogOptions.ApplicationName = persisted.ApplicationName.Trim();
                _siemOptions.ApplicationName = _tumLogOptions.ApplicationName;
            }

            if (!string.IsNullOrWhiteSpace(persisted.Environment))
            {
                _tumLogOptions.Environment = persisted.Environment.Trim();
                _siemOptions.Environment = _tumLogOptions.Environment;
            }

            if (persisted.AlertRiskThreshold is >= MinAlertRiskThreshold and <= MaxAlertRiskThreshold)
            {
                _siemOptions.AlertRiskThreshold = persisted.AlertRiskThreshold.Value;
            }

            if (persisted.EnableAutoPiiMasking.HasValue)
            {
                _tumLogOptions.EnableAutoPiiMasking = persisted.EnableAutoPiiMasking.Value;
                _siemOptions.EnableAutoPiiMasking = persisted.EnableAutoPiiMasking.Value;
            }

            if (persisted.EnableThreatDetection.HasValue)
            {
                _tumLogOptions.EnableThreatDetection = persisted.EnableThreatDetection.Value;
                _siemOptions.EnableThreatDetection = persisted.EnableThreatDetection.Value;
            }

            if (persisted.EnableMerkleChaining.HasValue)
            {
                _tumLogOptions.EnableMerkleChaining = persisted.EnableMerkleChaining.Value;
                _siemOptions.EnableMerkleChaining = persisted.EnableMerkleChaining.Value;
            }

            if (persisted.WormRetentionDays is >= MinWormRetentionDays and <= MaxWormRetentionDays)
            {
                _tumLogOptions.WormRetentionDays = persisted.WormRetentionDays.Value;
                _siemOptions.WormRetentionDays = persisted.WormRetentionDays.Value;
            }

            if (!string.IsNullOrWhiteSpace(persisted.NtpServerHost))
            {
                _tumLogOptions.NtpServerHost = persisted.NtpServerHost.Trim();
                _siemOptions.NtpServerHost = _tumLogOptions.NtpServerHost;
            }

            if (!string.IsNullOrWhiteSpace(persisted.DefenseMode) &&
                TryParseDefenseMode(persisted.DefenseMode, out var mode))
            {
                _tumLogOptions.DefenseMode = mode;
            }

            if (persisted.CorsOrigins != null)
            {
                _siemOptions.CorsOrigins = persisted.CorsOrigins;
            }

            return persisted.UpdatedAtUtc;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to load persisted system settings from {Path}.", _settingsFilePath);
            return null;
        }
    }

    private void PersistSettingsAtomicallyLocked(PersistedSystemSettings settings)
    {
        string? dir = Path.GetDirectoryName(_settingsFilePath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_settingsFilePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(settings, IndentedJsonOptions));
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

            System.IO.File.Move(tempPath, _settingsFilePath, overwrite: true);
        }
        finally
        {
            if (System.IO.File.Exists(tempPath))
            {
                try { System.IO.File.Delete(tempPath); } catch { }
            }
        }
    }
}
