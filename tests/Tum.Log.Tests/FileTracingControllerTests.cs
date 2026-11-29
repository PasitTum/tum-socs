// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Log.Core.Models.Ebpf;
using Tum.Log.Infrastructure.Ebpf;
using Tum.Siem.Server.Controllers;
using Xunit;
using Tum.Siem.Infrastructure.Endpoint;

namespace Tum.Log.Tests;

public class FileTracingControllerTests
{
    private readonly FileTracingController _controller;
    private readonly EbpfFileHookMonitor _monitor;

    public FileTracingControllerTests()
    {
        _monitor = new EbpfFileHookMonitor();
        var service = new EbpfFileTracingService(_monitor, NullLogger<EbpfFileTracingService>.Instance);
        _controller = new FileTracingController(service);
    }

    [Fact]
    public void GetStatus_ReturnsOkWithOperationalMetrics()
    {
        var actionResult = _controller.GetStatus();
        var okResult = Assert.IsType<OkObjectResult>(actionResult.Result);
        var response = Assert.IsType<EbpfFileStatusResponse>(okResult.Value);

        Assert.Equal("TUM-FIM", response.Engine);
        Assert.Equal("Standby", response.Status);
        Assert.Equal("PassiveTraceAnalyzer", response.Mode);
        Assert.NotNull(response.Statistics);
    }

    [Fact]
    public void IngestTrace_ValidTrace_ReturnsOkWithFileEvent()
    {
        var trace = new EbpfFileTraceRaw
        {
            Pid = 1234,
            Uid = 0,
            ProcessName = "update_service",
            FilePath = "/var/log/app.log",
            Syscall = EbpfFileSyscall.Write,
            Timestamp = DateTime.UtcNow
        };

        var actionResult = _controller.IngestTrace(trace);
        var okResult = Assert.IsType<OkObjectResult>(actionResult);
        var ev = Assert.IsType<EbpfFileEvent>(okResult.Value);
        Assert.Equal("/var/log/app.log", ev.FilePath);
        Assert.Equal(1234, ev.ProcessId);
    }

    [Fact]
    public void IngestTrace_NullOrEmptyFilePath_ReturnsBadRequest()
    {
        var trace = new EbpfFileTraceRaw { FilePath = "" };
        var actionResult = _controller.IngestTrace(trace);
        Assert.IsType<BadRequestObjectResult>(actionResult);
    }

    [Fact]
    public void RegisterBaseline_ValidRequest_RegistersHashSuccessfully()
    {
        var request = new RegisterBaselineRequest
        {
            FilePath = "/opt/agent/runner.exe",
            ExpectedSha256 = "11223344556677889900AABBCCDDEEFF11223344556677889900AABBCCDDEEFF"
        };

        var actionResult = _controller.RegisterBaseline(request);
        var okResult = Assert.IsType<OkObjectResult>(actionResult.Result);
        var response = Assert.IsType<RegisterBaselineResponse>(okResult.Value);
        Assert.Equal("/opt/agent/runner.exe", response.FilePath);

        // Verify baseline is reflected in monitor
        string? storedHash = _monitor.GetBinaryBaseline("/opt/agent/runner.exe");
        Assert.Equal(request.ExpectedSha256.ToLowerInvariant(), storedHash);
    }

    [Fact]
    public void IngestTrace_BinaryModification_ReturnsCriticalThreatAlert()
    {
        _controller.RegisterBaseline(new RegisterBaselineRequest
        {
            FilePath = "/usr/bin/sudo",
            ExpectedSha256 = "0000000000000000000000000000000000000000000000000000000000000001"
        });

        var trace = new EbpfFileTraceRaw
        {
            Pid = 9981,
            Uid = 0,
            ProcessName = "apt_simulator.bin",
            FilePath = "/usr/bin/sudo",
            Syscall = EbpfFileSyscall.Write,
            BufferContent = System.Text.Encoding.UTF8.GetBytes("MALICIOUS_MODIFICATION"),
            Timestamp = DateTime.UtcNow
        };

        var actionResult = _controller.IngestTrace(trace);
        var okResult = Assert.IsType<OkObjectResult>(actionResult);
        var alert = Assert.IsType<EbpfFileEvent>(okResult.Value);

        Assert.NotNull(alert);
        Assert.True(alert.IsTampering);
        Assert.Equal("Critical", alert.Severity);
        Assert.Equal("T1565.001", alert.MitreTechniqueId);
    }

    [Fact]
    public void IngestTrace_LogWipe_ReturnsCriticalAntiForensicAlert()
    {
        var trace = new EbpfFileTraceRaw
        {
            Pid = 9982,
            Uid = 0,
            ProcessName = "wiper_daemon",
            FilePath = "/var/log/tum-siem/tamper_ledger.jsonl",
            Syscall = EbpfFileSyscall.UnlinkAt,
            Timestamp = DateTime.UtcNow
        };

        var actionResult = _controller.IngestTrace(trace);
        var okResult = Assert.IsType<OkObjectResult>(actionResult);
        var alert = Assert.IsType<EbpfFileEvent>(okResult.Value);

        Assert.NotNull(alert);
        Assert.True(alert.IsTampering);
        Assert.Equal("Critical", alert.Severity);
        Assert.Equal("T1070.004", alert.MitreTechniqueId);
    }

    [Fact]
    public void GetTamperingAlerts_ReturnsRecentAlertList()
    {
        var trace = new EbpfFileTraceRaw
        {
            Pid = 9982,
            Uid = 0,
            ProcessName = "wiper_daemon",
            FilePath = "/var/log/tum-siem/tamper_ledger.jsonl",
            Syscall = EbpfFileSyscall.UnlinkAt,
            Timestamp = DateTime.UtcNow
        };
        _controller.IngestTrace(trace);

        var actionResult = _controller.GetTamperingAlerts(10);
        var okResult = Assert.IsType<OkObjectResult>(actionResult.Result);
        var response = Assert.IsType<TamperingAlertsResponse>(okResult.Value);
        Assert.True(response.Total >= 1);
    }
}
