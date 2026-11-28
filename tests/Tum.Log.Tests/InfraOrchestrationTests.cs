// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Tum.Log.Tests.Harnesses;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Models;
using Tum.Siem.Server.Services;
using Xunit;

namespace Tum.Trust.Security.Tests;

public class InfraOrchestrationTests
{
    private readonly HostTelemetryService _telemetry = new();
    private readonly InfraOrchestratorService _orchestrator = new();
    private readonly LoadTestHarness _loadTest = new();

    [Fact]
    public void HostTelemetryService_Should_Gather_Authentic_Or_Null_Local_Host_Metrics()
    {
        var local = _telemetry.GetLocalHostMetrics();

        Assert.NotNull(local);
        Assert.Equal("local-master-node", local.NodeId);
        Assert.Equal(Environment.MachineName, local.Hostname);
        Assert.True(local.CpuCoreCount > 0);
        Assert.True(local.ProcessWorkingSetBytes > 0);
        Assert.Equal("OSHostMemoryAndNetwork;ProcessCpu", local.TelemetryScope);
        Assert.NotEmpty(local.Disks);

        if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
        {
            Assert.NotNull(local.TotalMemoryBytes);
            Assert.True(local.TotalMemoryBytes > 0);
            Assert.NotNull(local.UsedMemoryBytes);
            Assert.NotNull(local.AvailableMemoryBytes);
        }

        if (local.IpAddress != null)
        {
            Assert.NotEqual("127.0.0.1", local.IpAddress);
            Assert.True(IPAddress.TryParse(local.IpAddress, out _));
        }

        if (local.TcpListenCount.HasValue)
        {
            Assert.True(local.TcpListenCount.Value >= 0);
        }
    }

    [Fact]
    public void HostTelemetryService_Should_Register_And_Retrieve_Remote_Nodes()
    {
        var remote = new HostNodeMetrics
        {
            NodeId = "worker-node-02",
            Hostname = "siem-worker-02.tum.internal",
            IpAddress = "10.0.1.25",
            CpuCoreCount = 16,
            CpuUsagePercent = 28.5,
            TotalMemoryBytes = 64L * 1024 * 1024 * 1024,
            UsedMemoryBytes = 18L * 1024 * 1024 * 1024
        };

        _telemetry.RegisterOrUpdateNode(remote);

        var nodes = _telemetry.GetAllNodes();
        Assert.Contains(nodes, n => n.NodeId == "worker-node-02");
    }

    [Fact]
    public async Task InfraOrchestratorService_Should_Fail_Closed_On_Kubernetes_Regardless_Of_Kubeconfig()
    {
        string? prior = Environment.GetEnvironmentVariable("KUBECONFIG");
        try
        {
            Environment.SetEnvironmentVariable("KUBECONFIG", null);
            var request = new CloudScaleRequest
            {
                Provider = CloudProviderType.Kubernetes,
                Namespace = "security",
                TargetDeploymentName = "tum-opensiem",
                DesiredReplicas = 8
            };

            var unconfiguredResult = await _orchestrator.ScaleAsync(request);
            Assert.False(unconfiguredResult.Success);
            Assert.Equal(CloudProviderType.Kubernetes, unconfiguredResult.Provider);
            Assert.Equal("[OFFLINE_UNCONFIGURED_KUBERNETES]", unconfiguredResult.ProviderAttribution);

            Environment.SetEnvironmentVariable("KUBECONFIG", "C:\\fake\\kubeconfig");
            var configuredResult = await _orchestrator.ScaleAsync(request);
            Assert.False(configuredResult.Success);
            Assert.Equal("[UNIMPLEMENTED_KUBERNETES_CLIENT]", configuredResult.ProviderAttribution);
            Assert.DoesNotContain("driver active", configuredResult.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Environment.SetEnvironmentVariable("KUBECONFIG", prior);
        }
    }

    [Fact]
    public async Task InfraOrchestratorService_Should_Fail_Closed_On_AwsEc2_Even_When_Credentials_Set()
    {
        string? prior = Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID");
        try
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE");

            var request = new CloudScaleRequest
            {
                Provider = CloudProviderType.AwsEc2,
                DesiredReplicas = 2,
                InstanceType = "c6i.2xlarge"
            };

            var result = await _orchestrator.ScaleAsync(request);

            Assert.False(result.Success);
            Assert.Equal(0, result.CurrentReplicas);
            Assert.Equal("[UNIMPLEMENTED_AWS_EC2_SDK]", result.ProviderAttribution);
            Assert.Contains("not configured/implemented", result.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AWS_ACCESS_KEY_ID", prior);
        }
    }

    [Theory]
    [InlineData("uptime")]
    [InlineData("disk-usage")]
    [InlineData("network-stats")]
    [InlineData("process-info")]
    public async Task InfraOrchestratorService_Should_Execute_Allowlisted_Diagnostic_Actions(string action)
    {
        var request = new HostCommandRequest
        {
            NodeId = "local-master-node",
            Command = action
        };

        var result = await _orchestrator.ExecuteHostCommandAsync(request);

        Assert.True(result.Success);
        Assert.Equal(0, result.ExitCode);
        Assert.False(string.IsNullOrWhiteSpace(result.StandardOutput));
    }

    [Fact]
    public async Task InfraOrchestratorService_Should_Execute_Benign_Echo_Command()
    {
        var request = new HostCommandRequest
        {
            NodeId = "local-master-node",
            Command = "echo SIEM_ONLINE"
        };

        var result = await _orchestrator.ExecuteHostCommandAsync(request);

        Assert.True(result.Success);
        Assert.Equal(0, result.ExitCode);
        Assert.Equal("SIEM_ONLINE", result.StandardOutput);
    }

    [Fact]
    public async Task InfraOrchestratorService_Should_Block_Destructive_Command_Via_Sentinel()
    {
        var request = new HostCommandRequest
        {
            NodeId = "local-master-node",
            Command = "rm -rf / --no-preserve-root"
        };

        var result = await _orchestrator.ExecuteHostCommandAsync(request);

        Assert.False(result.Success);
        Assert.Equal(-1, result.ExitCode);
        Assert.Contains("BLOCKED by Sovereign Sentinel", result.StandardError);
    }

    [Theory]
    [InlineData("powershell.exe -Command whoami")]
    [InlineData("uptime && whoami")]
    [InlineData("uptime; cat /etc/passwd")]
    [InlineData("cat /etc/shadow")]
    public async Task InfraOrchestratorService_Should_Reject_NonAllowlisted_Commands(string command)
    {
        var request = new HostCommandRequest
        {
            NodeId = "local-master-node",
            Command = command
        };

        var result = await _orchestrator.ExecuteHostCommandAsync(request);

        Assert.False(result.Success);
        Assert.Equal(-1, result.ExitCode);
        Assert.Contains("COMMAND_NOT_ALLOWLISTED", result.StandardError, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadTestHarness_Should_Execute_Stress_Test_And_Compute_Percentiles()
    {
        var scenario = new LoadTestScenario
        {
            TargetEps = 5_000,
            DurationSeconds = 2,
            RampUpSeconds = 1
        };

        var result = await _loadTest.RunStressTestAsync(scenario);

        Assert.NotNull(result);
        Assert.True(result.TotalEventsSent > 0);
        Assert.True(result.AverageEps > 0);
        Assert.True(result.LatencyP50Ms >= 0);
        Assert.True(result.LatencyP99Ms >= result.LatencyP50Ms);

        var cert = _loadTest.GenerateReadinessCertificate(result);
        Assert.NotNull(cert);
        Assert.StartsWith("TUM-SYNTH-IRC-", cert.CertificateId);
        Assert.NotEmpty(cert.CryptographicAttestationHash);
        Assert.Null(cert.EstimatedConcurrentCapacity);
        Assert.Null(cert.StorageIopsCapacity);
    }

    [Fact]
    public void InfraController_Endpoints_Should_Return_Expected_Responses()
    {
        var controller = new InfraController(_telemetry, _orchestrator);

        var nodesResult = controller.GetNodes();
        var nodesOk = Assert.IsType<OkObjectResult>(nodesResult);
        Assert.NotNull(nodesOk.Value);
    }
}
