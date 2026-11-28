// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Configuration;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Services;

/// <summary>
/// Durable endpoint agent fleet registry with atomic JSON persistence and constant-time SHA-256 token authentication.
/// </summary>
public sealed class AgentFleetService : IAgentFleetService
{
    private const string RegistryFileName = "agents_registry.json";
    private static readonly TimeSpan ActiveHeartbeatWindow = TimeSpan.FromMinutes(5);
    private static readonly byte[] DummyTokenHash = new byte[32];

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private sealed class PersistedAgentRecord
    {
        public string AgentId { get; set; } = string.Empty;
        public string Hostname { get; set; } = string.Empty;
        public string AgentGroup { get; set; } = "default";
        public string OsPlatform { get; set; } = "linux";
        public string? OsVersion { get; set; }
        public string? IpAddress { get; set; }
        public double? CpuUsagePercent { get; set; }
        public double? MemoryUsagePercent { get; set; }
        public double? DiskUsagePercent { get; set; }
        public int? InstalledPackagesCount { get; set; }
        public string TokenHashHex { get; set; } = string.Empty;
        public DateTimeOffset EnrolledAtUtc { get; set; }
        public DateTimeOffset? LastHeartbeatUtc { get; set; }
    }

    private readonly string _registryFilePath;
    private readonly ILogger<AgentFleetService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly object _lock = new();
    private readonly List<PersistedAgentRecord> _agents = new();

    public AgentFleetService(
        IOptions<SiemServerOptions> options,
        ILogger<AgentFleetService> logger,
        TimeProvider? timeProvider = null)
    {
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);

        _registryFilePath = Path.Combine(storageDir, RegistryFileName);
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _timeProvider = timeProvider ?? TimeProvider.System;

        LoadFromDiskNoLock();
    }

    public AgentFleetSummaryResponse GetFleetSummary()
    {
        lock (_lock)
        {
            DateTimeOffset now = _timeProvider.GetUtcNow();
            var dtos = _agents
                .Select(a => ToSummaryDto(a, now))
                .OrderByDescending(a => a.LastHeartbeatUtc ?? a.EnrolledAtUtc)
                .ToList();

            return new AgentFleetSummaryResponse
            {
                TotalAgents = dtos.Count,
                ActiveAgents = dtos.Count(a => a.Status == AgentStatusValues.Active),
                DisconnectedAgents = dtos.Count(a => a.Status == AgentStatusValues.Disconnected),
                PendingAgents = dtos.Count(a => a.Status == AgentStatusValues.Pending),
                Agents = dtos
            };
        }
    }

    public EnrollAgentResponse EnrollAgent(EnrollAgentRequest request, string? baseUrl = null)
    {
        ArgumentNullException.ThrowIfNull(request);

        string hostname = (request.Hostname ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(hostname))
        {
            throw new ArgumentException("Hostname is required to enroll an agent.", nameof(request));
        }

        if (hostname.Length > 255)
        {
            throw new ArgumentException("Hostname must not exceed 255 characters.", nameof(request));
        }

        string agentGroup = string.IsNullOrWhiteSpace(request.AgentGroup) ? "default" : request.AgentGroup.Trim();
        string osPlatform = string.IsNullOrWhiteSpace(request.OsPlatform) ? "linux" : request.OsPlatform.Trim().ToLowerInvariant();

        string agentId = $"agt-{Guid.NewGuid().ToString("N")[..12]}";
        string plaintextToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        string tokenHashHex = ComputeSha256Hex(plaintextToken);
        DateTimeOffset now = _timeProvider.GetUtcNow();

        var record = new PersistedAgentRecord
        {
            AgentId = agentId,
            Hostname = hostname,
            AgentGroup = agentGroup,
            OsPlatform = osPlatform,
            TokenHashHex = tokenHashHex,
            EnrolledAtUtc = now,
            LastHeartbeatUtc = null
        };

        lock (_lock)
        {
            _agents.Add(record);
            SaveToDiskAtomicNoLock();
        }

        _logger.LogInformation("Enrolled endpoint agent '{AgentId}' for host '{Hostname}' (group: {Group}, os: {Os})",
            agentId, hostname, agentGroup, osPlatform);

        string heartbeatPath = $"/api/agents/{agentId}/heartbeat";
        string fullEndpoint = string.IsNullOrWhiteSpace(baseUrl)
            ? heartbeatPath
            : $"{baseUrl.TrimEnd('/')}{heartbeatPath}";

        string curlCommand =
            $"curl -X POST \"{fullEndpoint}\" -H \"Content-Type: application/json\" -H \"X-Agent-Token: {plaintextToken}\" " +
            "-d '{\"ipAddress\":\"10.0.0.10\",\"osVersion\":\"Ubuntu 24.04\",\"cpuUsagePercent\":12.5,\"memoryUsagePercent\":44.2,\"diskUsagePercent\":38.0,\"installedPackagesCount\":412}'";

        string powerShellCommand =
            $"Invoke-RestMethod -Method Post -Uri \"{fullEndpoint}\" -Headers @{{ \"X-Agent-Token\" = \"{plaintextToken}\" }} -ContentType \"application/json\" " +
            "-Body '{\"ipAddress\":\"10.0.0.10\",\"osVersion\":\"Windows Server 2022\",\"cpuUsagePercent\":15.0,\"memoryUsagePercent\":48.0,\"diskUsagePercent\":42.0,\"installedPackagesCount\":185}'";

        return new EnrollAgentResponse
        {
            Agent = ToSummaryDto(record, now),
            EnrollmentToken = plaintextToken,
            HeartbeatEndpoint = heartbeatPath,
            CurlCommand = curlCommand,
            PowerShellCommand = powerShellCommand
        };
    }

    public AgentSummaryDto? RecordHeartbeat(string agentId, string? agentToken, AgentHeartbeatRequest request)
    {
        if (string.IsNullOrWhiteSpace(agentId) || string.IsNullOrWhiteSpace(agentToken))
        {
            return null;
        }

        request ??= new AgentHeartbeatRequest();
        ValidateMetrics(request);

        byte[] providedHash = SHA256.HashData(Encoding.UTF8.GetBytes(agentToken.Trim()));

        lock (_lock)
        {
            var record = _agents.FirstOrDefault(a =>
                string.Equals(a.AgentId, agentId.Trim(), StringComparison.OrdinalIgnoreCase));

            if (record == null)
            {
                // Constant-time dummy comparison to avoid leaking agent existence via timing
                _ = CryptographicOperations.FixedTimeEquals(providedHash, DummyTokenHash);
                return null;
            }

            byte[] storedHash;
            try
            {
                storedHash = Convert.FromHexString(record.TokenHashHex);
            }
            catch (FormatException)
            {
                return null;
            }

            if (storedHash.Length != providedHash.Length ||
                !CryptographicOperations.FixedTimeEquals(providedHash, storedHash))
            {
                _logger.LogWarning("Rejected agent heartbeat for '{AgentId}': invalid X-Agent-Token.", record.AgentId);
                return null;
            }

            DateTimeOffset now = _timeProvider.GetUtcNow();
            if (!string.IsNullOrWhiteSpace(request.IpAddress))
                record.IpAddress = request.IpAddress.Trim();
            if (!string.IsNullOrWhiteSpace(request.OsVersion))
                record.OsVersion = request.OsVersion.Trim();
            if (request.CpuUsagePercent.HasValue)
                record.CpuUsagePercent = Math.Round(request.CpuUsagePercent.Value, 2);
            if (request.MemoryUsagePercent.HasValue)
                record.MemoryUsagePercent = Math.Round(request.MemoryUsagePercent.Value, 2);
            if (request.DiskUsagePercent.HasValue)
                record.DiskUsagePercent = Math.Round(request.DiskUsagePercent.Value, 2);
            if (request.InstalledPackagesCount.HasValue)
                record.InstalledPackagesCount = request.InstalledPackagesCount.Value;

            record.LastHeartbeatUtc = now;
            SaveToDiskAtomicNoLock();

            return ToSummaryDto(record, now);
        }
    }

    public bool DeleteAgent(string agentId)
    {
        if (string.IsNullOrWhiteSpace(agentId))
        {
            return false;
        }

        lock (_lock)
        {
            int removed = _agents.RemoveAll(a =>
                string.Equals(a.AgentId, agentId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (removed > 0)
            {
                SaveToDiskAtomicNoLock();
                _logger.LogInformation("Revoked and deleted endpoint agent '{AgentId}'.", agentId.Trim());
                return true;
            }

            return false;
        }
    }

    private static void ValidateMetrics(AgentHeartbeatRequest request)
    {
        ValidatePercentage(request.CpuUsagePercent, nameof(request.CpuUsagePercent));
        ValidatePercentage(request.MemoryUsagePercent, nameof(request.MemoryUsagePercent));
        ValidatePercentage(request.DiskUsagePercent, nameof(request.DiskUsagePercent));

        if (request.InstalledPackagesCount.HasValue && request.InstalledPackagesCount.Value < 0)
        {
            throw new ArgumentException("InstalledPackagesCount must be non-negative.", nameof(request));
        }
    }

    private static void ValidatePercentage(double? value, string fieldName)
    {
        if (!value.HasValue) return;
        if (double.IsNaN(value.Value) || double.IsInfinity(value.Value) || value.Value < 0.0 || value.Value > 100.0)
        {
            throw new ArgumentException($"{fieldName} must be between 0 and 100.", fieldName);
        }
    }

    private static AgentSummaryDto ToSummaryDto(PersistedAgentRecord record, DateTimeOffset nowUtc)
    {
        string status;
        if (!record.LastHeartbeatUtc.HasValue)
        {
            status = AgentStatusValues.Pending;
        }
        else if (nowUtc - record.LastHeartbeatUtc.Value <= ActiveHeartbeatWindow)
        {
            status = AgentStatusValues.Active;
        }
        else
        {
            status = AgentStatusValues.Disconnected;
        }

        return new AgentSummaryDto
        {
            AgentId = record.AgentId,
            Hostname = record.Hostname,
            AgentGroup = record.AgentGroup,
            OsPlatform = record.OsPlatform,
            OsVersion = record.OsVersion,
            IpAddress = record.IpAddress,
            Status = status,
            CpuUsagePercent = record.CpuUsagePercent,
            MemoryUsagePercent = record.MemoryUsagePercent,
            DiskUsagePercent = record.DiskUsagePercent,
            InstalledPackagesCount = record.InstalledPackagesCount,
            EnrolledAtUtc = record.EnrolledAtUtc,
            LastHeartbeatUtc = record.LastHeartbeatUtc
        };
    }

    private static string ComputeSha256Hex(string value)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    }

    private void LoadFromDiskNoLock()
    {
        if (!File.Exists(_registryFilePath))
        {
            return;
        }

        try
        {
            string json = File.ReadAllText(_registryFilePath, Encoding.UTF8);
            var loaded = JsonSerializer.Deserialize<List<PersistedAgentRecord>>(json, JsonOptions);
            if (loaded != null)
            {
                _agents.Clear();
                _agents.AddRange(loaded.Where(a => !string.IsNullOrWhiteSpace(a.AgentId)));
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load persisted agent fleet registry from '{Path}'.", _registryFilePath);
        }
    }

    private void SaveToDiskAtomicNoLock()
    {
        string? dir = Path.GetDirectoryName(_registryFilePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = $"{_registryFilePath}.{Guid.NewGuid():N}.tmp";
        string json = JsonSerializer.Serialize(_agents, JsonOptions);
        File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        File.Move(tempPath, _registryFilePath, overwrite: true);
    }
}
