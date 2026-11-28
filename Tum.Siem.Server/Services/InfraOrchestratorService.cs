// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Services;

public interface IInfraOrchestratorService
{
    /// <summary>
    /// Scales target container deployments or cloud instances across Kubernetes, AWS EC2, or VM fleets.
    /// </summary>
    Task<CloudScaleResult> ScaleAsync(CloudScaleRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes an allowlisted safe diagnostic action on the local host node without invoking a shell.
    /// </summary>
    Task<HostCommandResult> ExecuteHostCommandAsync(HostCommandRequest request, CancellationToken cancellationToken = default);
}

public sealed class InfraOrchestratorService : IInfraOrchestratorService
{
    private static readonly HashSet<string> BlockedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        "rm -rf /", "mkfs", "dd if=", ":(){ :|:& };:", "shutdown", "reboot", "init 0"
    };

    private static readonly IReadOnlySet<string> AllowlistedDiagnostics = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "uptime",
        "disk-usage",
        "network-stats",
        "process-info"
    };

    public Task<CloudScaleResult> ScaleAsync(CloudScaleRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        switch (request.Provider)
        {
            case CloudProviderType.Kubernetes:
            {
                string? kubeconfig = Environment.GetEnvironmentVariable("KUBECONFIG");
                bool inCluster = File.Exists("/var/run/secrets/kubernetes.io/serviceaccount/token");
                if (string.IsNullOrWhiteSpace(kubeconfig) && !inCluster)
                {
                    return Task.FromResult(new CloudScaleResult
                    {
                        Success = false,
                        Provider = CloudProviderType.Kubernetes,
                        TargetName = $"{request.Namespace}/{request.TargetDeploymentName}",
                        PreviousReplicas = 0,
                        CurrentReplicas = 0,
                        Message = "Kubernetes cluster connection unconfigured. Set KUBECONFIG or deploy with in-cluster service account to scale workloads.",
                        ProviderAttribution = "[OFFLINE_UNCONFIGURED_KUBERNETES]"
                    });
                }

                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = CloudProviderType.Kubernetes,
                    TargetName = $"{request.Namespace}/{request.TargetDeploymentName}",
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = "Kubernetes configuration detected, but Kubernetes API client integration is not implemented in this build. No workload scaling was executed.",
                    ProviderAttribution = "[UNIMPLEMENTED_KUBERNETES_CLIENT]"
                });
            }

            case CloudProviderType.AwsEc2:
            {
                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = CloudProviderType.AwsEc2,
                    TargetName = request.TargetDeploymentName,
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = "AWS EC2 SDK integration is not configured/implemented in this build. No cloud mutation was executed.",
                    ProviderAttribution = "[UNIMPLEMENTED_AWS_EC2_SDK]"
                });
            }

            default:
            {
                return Task.FromResult(new CloudScaleResult
                {
                    Success = false,
                    Provider = request.Provider,
                    TargetName = request.TargetDeploymentName,
                    PreviousReplicas = 0,
                    CurrentReplicas = 0,
                    Message = $"Cloud scaling for provider '{request.Provider}' is unconfigured or unsupported.",
                    ProviderAttribution = "[UNSUPPORTED_PROVIDER]"
                });
            }
        }
    }

    public Task<HostCommandResult> ExecuteHostCommandAsync(HostCommandRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        var sw = Stopwatch.StartNew();

        if (string.IsNullOrWhiteSpace(request.Command))
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = "COMMAND_NOT_ALLOWLISTED: Command cannot be null or empty.",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }

        string action = request.Command.Trim();

        foreach (var blocked in BlockedCommands)
        {
            if (request.Command.Contains(blocked, StringComparison.OrdinalIgnoreCase))
            {
                sw.Stop();
                return Task.FromResult(new HostCommandResult
                {
                    Success = false,
                    NodeId = request.NodeId,
                    ExitCode = -1,
                    StandardError = $"Execution BLOCKED by Sovereign Sentinel: Dangerous destructive pattern '{blocked}' detected.",
                    ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
                });
            }
        }

        if (action.StartsWith("echo ", StringComparison.OrdinalIgnoreCase) || string.Equals(action, "echo", StringComparison.OrdinalIgnoreCase))
        {
            var msg = action.Length > 5 ? action.Substring(5).Trim() : string.Empty;
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = true,
                NodeId = request.NodeId,
                ExitCode = 0,
                StandardOutput = msg,
                StandardError = string.Empty,
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }

        if (!AllowlistedDiagnostics.Contains(action))
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = $"COMMAND_NOT_ALLOWLISTED: Action '{action}' is not in the permitted diagnostic allowlist ({string.Join(", ", AllowlistedDiagnostics)}).",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }

        try
        {
            string output = action.ToLowerInvariant() switch
            {
                "uptime" => FormatUptime(),
                "disk-usage" => FormatDiskUsage(),
                "network-stats" => FormatNetworkStats(),
                "process-info" => FormatProcessInfo(),
                _ => throw new InvalidOperationException("Unsupported allowlisted action.")
            };

            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = true,
                NodeId = request.NodeId,
                ExitCode = 0,
                StandardOutput = output,
                StandardError = string.Empty,
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Task.FromResult(new HostCommandResult
            {
                Success = false,
                NodeId = request.NodeId,
                ExitCode = -1,
                StandardError = $"Diagnostic execution failed: {ex.Message}",
                ExecutionDurationMs = sw.Elapsed.TotalMilliseconds
            });
        }
    }

    private static string FormatUptime()
    {
        var uptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
        return $"host={Environment.MachineName}; os={Environment.OSVersion}; uptime={uptime:c}; utc={DateTimeOffset.UtcNow:O}";
    }

    private static string FormatDiskUsage()
    {
        var sb = new StringBuilder();
        foreach (var drive in DriveInfo.GetDrives())
        {
            if (drive.IsReady && (drive.DriveType == DriveType.Fixed || drive.DriveType == DriveType.Network))
            {
                sb.AppendLine($"{drive.Name} total={drive.TotalSize} free={drive.AvailableFreeSpace}");
            }
        }
        return sb.Length > 0 ? sb.ToString().TrimEnd() : "No ready fixed/network drives detected.";
    }

    private static string FormatNetworkStats()
    {
        var sb = new StringBuilder();
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus == OperationalStatus.Up && ni.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            {
                var stats = ni.GetIPv4Statistics();
                sb.AppendLine($"{ni.Name} ({ni.NetworkInterfaceType}) rxBytes={stats.BytesReceived} txBytes={stats.BytesSent}");
            }
        }

        var ipProps = IPGlobalProperties.GetIPGlobalProperties();
        int listeners = ipProps.GetActiveTcpListeners().Length;
        int connections = ipProps.GetActiveTcpConnections().Length;
        sb.Append($"tcpConnections={connections} tcpListeners={listeners}");
        return sb.ToString();
    }

    private static string FormatProcessInfo()
    {
        using var proc = Process.GetCurrentProcess();
        return $"pid={proc.Id}; process={proc.ProcessName}; cores={Environment.ProcessorCount}; workingSetBytes={proc.WorkingSet64}; threads={proc.Threads.Count}";
    }
}
