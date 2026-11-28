// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Persistence;

public sealed record ControlPlaneUserRecord
{
    public string Username { get; init; } = string.Empty;
    public byte[] Salt { get; init; } = Array.Empty<byte>();
    public byte[] PasswordHash { get; init; } = Array.Empty<byte>();
    public string FullName { get; init; } = string.Empty;
    public string Role { get; init; } = AdminUserRoles.SocAnalyst;
    public string Department { get; init; } = string.Empty;
    public bool IsActive { get; init; } = true;
    public IReadOnlyList<string> Permissions { get; init; } = Array.Empty<string>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ControlPlaneRevokedTokenRecord
{
    public string Jti { get; init; } = string.Empty;
    public string Username { get; init; } = string.Empty;
    public DateTimeOffset RevokedAtUtc { get; init; }
    public DateTimeOffset ExpiresAtUtc { get; init; }
}

public sealed record ControlPlaneSettingRecord
{
    public string SettingKey { get; init; } = string.Empty;
    public string SettingValueJson { get; init; } = "{}";
    public string? UpdatedBy { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ControlPlaneAiConfigRecord
{
    public string ConfigId { get; init; } = "default";
    public bool Enabled { get; init; }
    public string Provider { get; init; } = AiProviders.Ollama;
    public string BaseUrl { get; init; } = "http://localhost:11434";
    public string ModelName { get; init; } = string.Empty;
    public string? ApiKey { get; init; }
    public int TimeoutSeconds { get; init; } = 60;
    public double Temperature { get; init; } = 0.2;
    public int MaxTokens { get; init; } = 1500;
    public string? UpdatedBy { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record ControlPlaneAiHistoryRecord
{
    public Guid AnalysisId { get; init; } = Guid.NewGuid();
    public string RequestedBy { get; init; } = "system";
    public string Mode { get; init; } = "batch";
    public string? TargetLogId { get; init; }
    public string Provider { get; init; } = string.Empty;
    public string ModelName { get; init; } = string.Empty;
    public bool IsLocalEndpoint { get; init; }
    public string? AttackClassification { get; init; }
    public string? SeverityAssessment { get; init; }
    public string? Confidence { get; init; }
    public string Summary { get; init; } = string.Empty;
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> RecommendedActions { get; init; } = Array.Empty<string>();
    public string? SuggestedRuleYaml { get; init; }
    public double LatencyMs { get; init; }
    public DateTimeOffset AnalyzedAtUtc { get; init; }
}

public sealed record ControlPlaneAlertChannelRecord
{
    public string ChannelId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string ChannelType { get; init; } = AlertChannelTypes.Webhook;
    public string EndpointUrl { get; init; } = string.Empty;
    public bool Enabled { get; init; } = true;
    public int MinRiskScore { get; init; } = 70;
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
    public DateTimeOffset? LastTestedAtUtc { get; init; }
    public bool? LastTestSucceeded { get; init; }
}

public sealed record ControlPlaneAgentRecord
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string? IpAddress { get; init; }
    public string OsPlatform { get; init; } = "linux";
    public string? OsVersion { get; init; }
    public string AgentGroup { get; init; } = "default";
    public string Status { get; init; } = AgentStatusValues.Pending;
    public byte[] TokenHash { get; init; } = Array.Empty<byte>();
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }
    public DateTimeOffset? LastHeartbeatUtc { get; init; }
    public DateTimeOffset EnrolledAtUtc { get; init; }
}

public sealed record ControlPlaneIncidentRecord
{
    public string IncidentId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Severity { get; init; } = "Medium";
    public string Status { get; init; } = "open";
    public string Description { get; init; } = string.Empty;
    public string? AssignedTo { get; init; }
    public string CreatedBy { get; init; } = "system";
    public string? SourceIp { get; init; }
    public IReadOnlyList<string> RelatedLogIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();
    public IReadOnlyList<IncidentNoteDto> Notes { get; init; } = Array.Empty<IncidentNoteDto>();
    public DateTimeOffset CreatedAtUtc { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

/// <summary>
/// Typed persistence abstraction for TUM-OpenSIEM application control-plane state
/// (Users, Revoked Tokens, System Settings, AI Provider Config &amp; History, Alert Channels,
/// Endpoint Agents, and Security Incidents).
/// </summary>
public interface IControlPlaneStore
{
    /// <summary>
    /// Human-readable backend identifier exposed in status diagnostics (e.g., <c>PostgreSQL</c>).
    /// </summary>
    string BackendName { get; }

    /// <summary>
    /// Idempotently creates or upgrades required control-plane tables and additive columns.
    /// </summary>
    Task EnsureSchemaAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes a live database connectivity probe. Returns <c>false</c> when unreachable without throwing.
    /// </summary>
    Task<bool> CheckHealthAsync(CancellationToken cancellationToken = default);

    // Users & Revoked Tokens
    IReadOnlyList<ControlPlaneUserRecord> LoadUsers();
    void UpsertUser(ControlPlaneUserRecord user);
    bool DeleteUser(string username);

    IReadOnlyList<ControlPlaneRevokedTokenRecord> LoadRevokedTokens(DateTimeOffset nowUtc);
    void UpsertRevokedToken(ControlPlaneRevokedTokenRecord token);
    int PurgeExpiredRevokedTokens(DateTimeOffset nowUtc);

    // System Settings
    ControlPlaneSettingRecord? LoadSettingJson(string settingKey);
    void UpsertSettingJson(string settingKey, string jsonValue, string? updatedBy, DateTimeOffset updatedAtUtc);

    // AI Provider Config & Analysis History
    ControlPlaneAiConfigRecord? LoadAiConfig(string configId = "default");
    void UpsertAiConfig(ControlPlaneAiConfigRecord config);
    void AppendAiHistory(ControlPlaneAiHistoryRecord entry);
    IReadOnlyList<ControlPlaneAiHistoryRecord> LoadRecentAiHistory(int limit = 50);

    // Alert Channels
    IReadOnlyList<ControlPlaneAlertChannelRecord> LoadAlertChannels();
    void UpsertAlertChannel(ControlPlaneAlertChannelRecord channel);
    bool DeleteAlertChannel(string channelId);

    // Endpoint Agents
    IReadOnlyList<ControlPlaneAgentRecord> LoadAgents();
    void UpsertAgent(ControlPlaneAgentRecord agent);
    bool DeleteAgent(string agentId);

    // Security Incidents
    IReadOnlyList<ControlPlaneIncidentRecord> LoadIncidents();
    void UpsertIncident(ControlPlaneIncidentRecord incident);
    bool DeleteIncident(string incidentId);
}
