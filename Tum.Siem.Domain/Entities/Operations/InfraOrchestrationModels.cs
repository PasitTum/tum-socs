// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Operations;

public enum CloudProviderType
{
    Kubernetes = 1,
    AwsEc2 = 2,
    LinuxSshHost = 3,
    LocalEmulated = 4
}

public enum NodeHealthStatus
{
    Healthy = 1,
    Warning = 2,
    Critical = 3,
    Offline = 4
}

public sealed record CloudScaleRequest
{
    public CloudProviderType Provider { get; init; } = CloudProviderType.Kubernetes;
    public string TargetClusterOrHost { get; init; } = "default-cluster";
    public string Namespace { get; init; } = "default";
    public string TargetDeploymentName { get; init; } = "tum-opensiem";
    public int DesiredReplicas { get; init; } = 4;
    public string InstanceType { get; init; } = "c6i.4xlarge";
    public Dictionary<string, string> Parameters { get; init; } = new();
}

public sealed record CloudScaleResult
{
    public bool Success { get; init; }
    public CloudProviderType Provider { get; init; }
    public string TargetName { get; init; } = string.Empty;
    public int PreviousReplicas { get; init; }
    public int CurrentReplicas { get; init; }
    public string Message { get; init; } = string.Empty;
    public DateTimeOffset ExecutedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string ProviderAttribution { get; init; } = "[SYSTEM]";
}

public sealed record HostCommandRequest
{
    public string NodeId { get; init; } = string.Empty;
    public string Command { get; init; } = string.Empty;
    public int TimeoutSeconds { get; init; } = 15;
}

public sealed record HostCommandResult
{
    public bool Success { get; init; }
    public string NodeId { get; init; } = string.Empty;
    public int ExitCode { get; init; }
    public string StandardOutput { get; init; } = string.Empty;
    public string StandardError { get; init; } = string.Empty;
    public double ExecutionDurationMs { get; init; }
}

public sealed record DiskMetrics
{
    public string MountPoint { get; init; } = "/";
    public long TotalBytes { get; init; }
    public long FreeBytes { get; init; }
    public double UsagePercent => TotalBytes > 0
        ? Math.Round((double)(TotalBytes - FreeBytes) / TotalBytes * 100.0, 1)
        : 0.0;
    public double? ReadIops { get; init; }
    public double? WriteIops { get; init; }
}

public sealed record HostNodeMetrics
{
    public string NodeId { get; init; } = Guid.NewGuid().ToString("N");
    public string Hostname { get; init; } = Environment.MachineName;
    public string? IpAddress { get; init; }
    public string OsDescription { get; init; } = Environment.OSVersion.ToString();
    public int CpuCoreCount { get; init; } = Environment.ProcessorCount;
    public double? CpuUsagePercent { get; init; }
    public double? ProcessCpuUsagePercent { get; init; }
    public long? TotalMemoryBytes { get; init; }
    public long? UsedMemoryBytes { get; init; }
    public long? AvailableMemoryBytes { get; init; }
    public long ProcessWorkingSetBytes { get; init; }
    public double? MemoryUsagePercent => TotalMemoryBytes > 0 && UsedMemoryBytes.HasValue
        ? Math.Round((double)UsedMemoryBytes.Value / TotalMemoryBytes.Value * 100.0, 1)
        : null;
    public List<DiskMetrics> Disks { get; init; } = new();
    public double? InboundKbps { get; init; }
    public double? OutboundKbps { get; init; }
    public int? TcpEstablishedCount { get; init; }
    public int? TcpTimeWaitCount { get; init; }
    public int? TcpListenCount { get; init; }
    public string TelemetryScope { get; init; } = "OSHostMemoryAndNetwork;ProcessCpu";
    public NodeHealthStatus Status { get; init; } = NodeHealthStatus.Healthy;
    public DateTimeOffset LastHeartbeatUtc { get; init; } = DateTimeOffset.UtcNow;
}
