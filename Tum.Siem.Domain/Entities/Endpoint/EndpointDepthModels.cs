// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Domain.Entities.Endpoint;

public sealed record InventoryPackageDto
{
    public string Ecosystem { get; init; } = "Linux";
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string? Architecture { get; init; }
    public string? Description { get; init; }
}

public sealed record InventoryPortDto
{
    public string Protocol { get; init; } = "TCP";
    public string LocalAddress { get; init; } = string.Empty;
    public int LocalPort { get; init; }
    public string State { get; init; } = "LISTEN";
}

public sealed record InventoryProcessDto
{
    public int Pid { get; init; }
    public string Name { get; init; } = string.Empty;
    public double WorkingSetMb { get; init; }
    public int? ParentPid { get; init; }
    public string? ParentName { get; init; }
}

public sealed record InventoryNetworkInterfaceDto
{
    public string Name { get; init; } = string.Empty;
    public string InterfaceType { get; init; } = string.Empty;
    public string Status { get; init; } = string.Empty;
    public string? MacAddress { get; init; }
    public IReadOnlyList<string> IpAddresses { get; init; } = Array.Empty<string>();
}

public sealed record AgentInventoryReportRequest
{
    public string OsDescription { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public DateTimeOffset CollectedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<InventoryPackageDto> Packages { get; init; } = Array.Empty<InventoryPackageDto>();
    public IReadOnlyList<InventoryPortDto> ListeningPorts { get; init; } = Array.Empty<InventoryPortDto>();
    public IReadOnlyList<InventoryProcessDto> Processes { get; init; } = Array.Empty<InventoryProcessDto>();
    public IReadOnlyList<InventoryNetworkInterfaceDto> NetworkInterfaces { get; init; } = Array.Empty<InventoryNetworkInterfaceDto>();
    public IReadOnlyList<string> CollectionWarnings { get; init; } = Array.Empty<string>();
}

public sealed record AgentInventorySnapshotDto
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string OsDescription { get; init; } = string.Empty;
    public string Architecture { get; init; } = string.Empty;
    public DateTimeOffset CollectedAtUtc { get; init; }
    public DateTimeOffset ReceivedAtUtc { get; init; }
    public IReadOnlyList<InventoryPackageDto> Packages { get; init; } = Array.Empty<InventoryPackageDto>();
    public IReadOnlyList<InventoryPortDto> ListeningPorts { get; init; } = Array.Empty<InventoryPortDto>();
    public IReadOnlyList<InventoryProcessDto> Processes { get; init; } = Array.Empty<InventoryProcessDto>();
    public IReadOnlyList<InventoryNetworkInterfaceDto> NetworkInterfaces { get; init; } = Array.Empty<InventoryNetworkInterfaceDto>();
    public IReadOnlyList<string> CollectionWarnings { get; init; } = Array.Empty<string>();

    /// <summary>Local AI runtimes (LLM daemons, agent builders, MCP servers) found in this report.</summary>
    public IReadOnlyList<AiShadowItFindingDto> AiRuntimeFindings { get; init; } = Array.Empty<AiShadowItFindingDto>();
}

/// <summary>An AI runtime found on an endpoint: discovered (process seen) or exposed (its port bound beyond loopback).</summary>
public sealed record AiShadowItFindingDto
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string Runtime { get; init; } = string.Empty;
    public string Severity { get; init; } = "Low";
    public bool Exposed { get; init; }
    public string? ListenAddress { get; init; }
    public string Evidence { get; init; } = string.Empty;
}

public sealed record AgentFimBaselineFileDto
{
    public string FilePath { get; init; } = string.Empty;
    public string Sha256Hex { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
}

public sealed record AgentFimSnapshotRequest
{
    public DateTimeOffset CapturedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public IReadOnlyList<string> MonitoredPaths { get; init; } = Array.Empty<string>();
    public int TotalIndexedFiles { get; init; }
    public IReadOnlyList<AgentFimBaselineFileDto> Files { get; init; } = Array.Empty<AgentFimBaselineFileDto>();
}

public sealed record AgentFimSnapshotDto
{
    public string AgentId { get; init; } = string.Empty;
    public DateTimeOffset CapturedAtUtc { get; init; }
    public DateTimeOffset ReceivedAtUtc { get; init; }
    public IReadOnlyList<string> MonitoredPaths { get; init; } = Array.Empty<string>();
    public int TotalIndexedFiles { get; init; }
    public IReadOnlyList<AgentFimBaselineFileDto> Files { get; init; } = Array.Empty<AgentFimBaselineFileDto>();
}

public sealed record FimAlertRecordDto
{
    public string EventId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string AgentName { get; init; } = string.Empty;
    public string EventName { get; init; } = string.Empty;
    public string ChangeType { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string FilePath { get; init; } = string.Empty;
    public string? OldHash { get; init; }
    public string? NewHash { get; init; }
    public string Summary { get; init; } = string.Empty;
    public string Source { get; init; } = "AgentFIM";
}

public sealed record FimInventoryFileRowDto
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string FilePath { get; init; } = string.Empty;
    public string Sha256Hex { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteTimeUtc { get; init; }
}

public sealed record FimModuleSummaryResponse
{
    public int TotalAgentsReporting { get; init; }
    public int TotalMonitoredFiles { get; init; }
    public int TotalFimEvents { get; init; }
    public int CreatedEventsCount { get; init; }
    public int ModifiedEventsCount { get; init; }
    public int DeletedEventsCount { get; init; }
    public int RenamedEventsCount { get; init; }
    public int PassiveEbpfAlertsCount { get; init; }
    public IReadOnlyList<string> MonitoredPaths { get; init; } = Array.Empty<string>();
    public IReadOnlyList<FimAlertRecordDto> RecentEvents { get; init; } = Array.Empty<FimAlertRecordDto>();
    public IReadOnlyList<FimInventoryFileRowDto> AgentFiles { get; init; } = Array.Empty<FimInventoryFileRowDto>();
}

public sealed record AgentGroupDto
{
    public string GroupId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public IReadOnlyList<string> FimMonitoredPaths { get; init; } = Array.Empty<string>();
    public bool CollectInventory { get; init; } = true;
    public int HeartbeatIntervalSeconds { get; init; } = 30;
    public bool IsSystemDefault { get; init; }
    public int AssignedAgentCount { get; init; }
    public DateTimeOffset UpdatedAtUtc { get; init; }
}

public sealed record UpsertAgentGroupRequest
{
    public string Name { get; init; } = string.Empty;
    public string? Description { get; init; }
    public IReadOnlyList<string>? FimMonitoredPaths { get; init; }
    public bool CollectInventory { get; init; } = true;
    public int HeartbeatIntervalSeconds { get; init; } = 30;
}

public sealed record AgentVulnerabilityFindingDto
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public string VulnerabilityId { get; init; } = string.Empty;
    public string PackageName { get; init; } = string.Empty;
    public string InstalledVersion { get; init; } = string.Empty;
    public string Ecosystem { get; init; } = string.Empty;
    public string Severity { get; init; } = "UNKNOWN";
    public string? FixedVersion { get; init; }
    public string Summary { get; init; } = string.Empty;
    public string? ReferenceUrl { get; init; }

    /// <summary>
    /// Other ids of the same vulnerability (e.g. the CVE behind an OSV/GHSA id), for KEV matching. Null for a scan
    /// stored before aliases were captured: such a finding is flagged for rescan rather than silently unmatched.
    /// </summary>
    public IReadOnlyList<string>? Aliases { get; init; }
}

public sealed record AgentVulnerabilityScanResult
{
    public string AgentId { get; init; } = string.Empty;
    public string Hostname { get; init; } = string.Empty;
    public DateTimeOffset ScannedAtUtc { get; init; }
    public int PackagesEvaluated { get; init; }
    public int FindingsCount { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public IReadOnlyList<string> SkippedEcosystemWarnings { get; init; } = Array.Empty<string>();
    public IReadOnlyList<AgentVulnerabilityFindingDto> Findings { get; init; } = Array.Empty<AgentVulnerabilityFindingDto>();
}

public sealed record FleetVulnerabilitySummaryResponse
{
    public int TotalAgentsScanned { get; init; }
    public int TotalPackagesEvaluated { get; init; }
    public int VulnerableAgentsCount { get; init; }
    public int TotalFindings { get; init; }
    public int CriticalCount { get; init; }
    public int HighCount { get; init; }
    public int MediumCount { get; init; }
    public int LowCount { get; init; }
    public IReadOnlyList<AgentVulnerabilityScanResult> AgentSummaries { get; init; } = Array.Empty<AgentVulnerabilityScanResult>();
    public IReadOnlyList<AgentVulnerabilityFindingDto> Findings { get; init; } = Array.Empty<AgentVulnerabilityFindingDto>();
}

public sealed record AgentRecentLogRowDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string PayloadSanitized { get; init; } = string.Empty;
}

public sealed record AgentExploreDetailResponse
{
    public AgentSummaryDto Agent { get; init; } = new();
    public AgentInventorySnapshotDto? Inventory { get; init; }
    public AgentFimSnapshotDto? FimSnapshot { get; init; }
    public AgentVulnerabilityScanResult? LatestVulnerabilityScan { get; init; }
    public IReadOnlyList<FimAlertRecordDto> RecentFimEvents { get; init; } = Array.Empty<FimAlertRecordDto>();
    public IReadOnlyList<AgentRecentLogRowDto> RecentLogs { get; init; } = Array.Empty<AgentRecentLogRowDto>();
}

public sealed record DeployWizardStepDto
{
    public int StepNumber { get; init; }
    public string Title { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string CommandSnippet { get; init; } = string.Empty;
}

public sealed record DeployAgentWizardResponse
{
    public string TargetOs { get; init; } = "linux";
    public string ServerUrl { get; init; } = string.Empty;
    public string AgentGroup { get; init; } = "default";
    public string AgentBinaryName { get; init; } = "Tum.Siem.Agent";
    public IReadOnlyList<DeployWizardStepDto> Steps { get; init; } = Array.Empty<DeployWizardStepDto>();
}
