// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Text.Json.Serialization;
using Tum.Siem.Agent.Configuration;

namespace Tum.Siem.Agent.Models;

/// <summary>
/// Wire payload for POST /api/agents/{agentId}/heartbeat matching Tum.Siem.Server's AgentHeartbeatRequest.
/// </summary>
public sealed record AgentHeartbeatPayload
{
    public string? IpAddress { get; init; }
    public string? OsVersion { get; init; }
    public double? CpuUsagePercent { get; init; }
    public double? MemoryUsagePercent { get; init; }
    public double? DiskUsagePercent { get; init; }
    public int? InstalledPackagesCount { get; init; }
}

/// <summary>
/// Lightweight response payload returned by POST /api/agents/{agentId}/heartbeat.
/// </summary>
public sealed record AgentHeartbeatResponse
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public DateTimeOffset? LastHeartbeatUtc { get; init; }
}

/// <summary>
/// Single endpoint telemetry, FIM alert, or tailed log event sent to POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventDto
{
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string Message { get; init; } = string.Empty;
    public string? SourcePath { get; init; }
    public string? FileHashBefore { get; init; }
    public string? FileHashAfter { get; init; }
    public string Category { get; init; } = "AuditTrail";
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Batch envelope for POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventBatchPayload
{
    public IReadOnlyList<AgentEventDto> Events { get; init; } = Array.Empty<AgentEventDto>();
}

/// <summary>
/// Server acknowledgement payload for POST /api/agents/{agentId}/events.
/// </summary>
public sealed record AgentEventIngestResponse
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public int IngestedCount { get; init; }
    public List<string> LogIds { get; init; } = new();
}

/// <summary>
/// File integrity change classification detected by FileIntegrityMonitor.
/// </summary>
public enum FimChangeType
{
    Created = 1,
    Modified = 2,
    Deleted = 3,
    Renamed = 4
}

/// <summary>
/// Authentic file integrity monitoring change record with cryptographic SHA-256 digests.
/// </summary>
public sealed record FimChangeEvent
{
    public FimChangeType ChangeType { get; init; }
    public string FilePath { get; init; } = string.Empty;
    public string? OldFilePath { get; init; }
    public string? OldHash { get; init; }
    public string? NewHash { get; init; }
    public long? SizeBytes { get; init; }
    public DateTimeOffset DetectedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public AgentEventDto ToAgentEvent()
    {
        string eventName = ChangeType switch
        {
            FimChangeType.Created => "FIM.FILE_CREATED",
            FimChangeType.Modified => "FIM.FILE_MODIFIED",
            FimChangeType.Deleted => "FIM.FILE_DELETED",
            FimChangeType.Renamed => "FIM.FILE_RENAMED",
            _ => "FIM.FILE_CHANGE"
        };

        string severity = ChangeType == FimChangeType.Created ? "Information" : "Warning";
        string category = ChangeType == FimChangeType.Created ? "AuditTrail" : "SecurityThreat";

        string message = ChangeType switch
        {
            FimChangeType.Created =>
                $"FIM detected file creation at '{FilePath}' (size={SizeBytes ?? 0} bytes, sha256={NewHash ?? "n/a"}).",
            FimChangeType.Modified =>
                $"FIM detected content modification at '{FilePath}' (size={SizeBytes ?? 0} bytes, oldSha256={OldHash ?? "n/a"}, newSha256={NewHash ?? "n/a"}).",
            FimChangeType.Deleted =>
                $"FIM detected file deletion at '{FilePath}' (previousSha256={OldHash ?? "n/a"}).",
            FimChangeType.Renamed =>
                $"FIM detected file rename from '{OldFilePath ?? "unknown"}' to '{FilePath}' (sha256={NewHash ?? OldHash ?? "n/a"}).",
            _ => $"FIM detected change at '{FilePath}'."
        };

        return new AgentEventDto
        {
            EventName = eventName,
            Severity = severity,
            Message = message,
            SourcePath = FilePath,
            FileHashBefore = OldHash,
            FileHashAfter = NewHash,
            Category = category,
            TimestampUtc = DetectedAtUtc
        };
    }
}

/// <summary>
/// A single authentic line tailed from a monitored local log file.
/// </summary>
public sealed record TailedLogLine
{
    public string FilePath { get; init; } = string.Empty;
    public string Line { get; init; } = string.Empty;
    public long ByteOffset { get; init; }
    public DateTimeOffset CapturedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public AgentEventDto ToAgentEvent()
    {
        string severity = InferSeverity(Line);
        return new AgentEventDto
        {
            EventName = "AGENT.LOG_LINE",
            Severity = severity,
            Message = Line,
            SourcePath = FilePath,
            Category = severity is "Error" or "Critical" ? "SecurityThreat" : "AuditTrail",
            TimestampUtc = CapturedAtUtc
        };
    }

    private static string InferSeverity(string line)
    {
        if (line.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("FATAL", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("ALERT", StringComparison.OrdinalIgnoreCase))
        {
            return "Critical";
        }

        if (line.Contains("ERROR", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("FAILED", StringComparison.OrdinalIgnoreCase) ||
            line.Contains("DENIED", StringComparison.OrdinalIgnoreCase))
        {
            return "Error";
        }

        if (line.Contains("WARN", StringComparison.OrdinalIgnoreCase))
        {
            return "Warning";
        }

        return "Information";
    }
}

/// <summary>
/// Source-generated System.Text.Json serialization context ensuring full Native AOT compatibility.
/// </summary>
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(AgentOptions))]
[JsonSerializable(typeof(AgentHeartbeatPayload))]
[JsonSerializable(typeof(AgentHeartbeatResponse))]
[JsonSerializable(typeof(AgentEventDto))]
[JsonSerializable(typeof(AgentEventBatchPayload))]
[JsonSerializable(typeof(AgentEventIngestResponse))]
public sealed partial class AgentJsonContext : JsonSerializerContext
{
}
