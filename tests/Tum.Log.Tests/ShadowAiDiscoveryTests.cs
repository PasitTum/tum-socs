// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Agent.Services;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;

namespace Tum.Trust.Security.Tests;

public sealed class ShadowAiDiscoveryTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        if (Directory.Exists(dir))
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Evaluate_Should_Flag_Exposed_Ollama_As_Critical()
    {
        var snapshot = new AgentInventorySnapshotDto
        {
            AgentId = "agent-ai-01",
            Hostname = "gpu-workstation-01",
            ReceivedAtUtc = DateTimeOffset.UtcNow,
            Processes =
            [
                new InventoryProcessDto
                {
                    Pid = 4201,
                    Name = "ollama",
                    ExecutablePath = "/usr/local/bin/ollama",
                    CommandLine = "ollama serve",
                    WorkingSetMb = 1024.0
                }
            ],
            ListeningPorts =
            [
                new InventoryPortDto
                {
                    Protocol = "TCP",
                    LocalAddress = "0.0.0.0",
                    LocalPort = 11434,
                    State = "LISTEN"
                }
            ]
        };

        var findings = ShadowAiDiscoveryEvaluator.Evaluate(snapshot);

        var finding = Assert.Single(findings);
        Assert.Equal("Ollama", finding.Runtime);
        Assert.Equal("LocalLlmDaemon", finding.Category);
        Assert.Equal("Critical", finding.Severity);
        Assert.Equal(90, finding.RiskScore);
        Assert.True(finding.IsExposedNonLoopback);
        Assert.Equal(11434, finding.ListeningPort);
        Assert.Equal("0.0.0.0", finding.ListeningAddress);
        Assert.Equal("T1588.002", finding.MitreTechnique);
    }

    [Fact]
    public void Evaluate_Should_Flag_Loopback_Vllm_As_High()
    {
        var snapshot = new AgentInventorySnapshotDto
        {
            AgentId = "agent-ai-02",
            Hostname = "ml-node-02",
            ReceivedAtUtc = DateTimeOffset.UtcNow,
            Processes =
            [
                new InventoryProcessDto
                {
                    Pid = 5100,
                    Name = "python3",
                    ExecutablePath = "/usr/bin/python3",
                    CommandLine = "python3 -m vllm.entrypoints.openai.api_server --model meta-llama/Llama-3-8B --port 8000",
                    WorkingSetMb = 4096.0
                }
            ],
            ListeningPorts =
            [
                new InventoryPortDto
                {
                    Protocol = "TCP",
                    LocalAddress = "127.0.0.1",
                    LocalPort = 8000,
                    State = "LISTEN"
                }
            ]
        };

        var findings = ShadowAiDiscoveryEvaluator.Evaluate(snapshot);

        var finding = Assert.Single(findings);
        Assert.Equal("vLLM", finding.Runtime);
        Assert.Equal("High", finding.Severity);
        Assert.Equal(70, finding.RiskScore);
        Assert.False(finding.IsExposedNonLoopback);
        Assert.Equal(8000, finding.ListeningPort);
    }

    [Fact]
    public void Evaluate_Should_Flag_Stdio_McpServer_As_Warning()
    {
        var snapshot = new AgentInventorySnapshotDto
        {
            AgentId = "agent-dev-03",
            Hostname = "dev-laptop-03",
            ReceivedAtUtc = DateTimeOffset.UtcNow,
            Processes =
            [
                new InventoryProcessDto
                {
                    Pid = 8891,
                    Name = "node",
                    ExecutablePath = "/usr/bin/node",
                    CommandLine = "npx @modelcontextprotocol/server-filesystem /etc/ssh",
                    WorkingSetMb = 92.5
                }
            ],
            ListeningPorts = Array.Empty<InventoryPortDto>()
        };

        var findings = ShadowAiDiscoveryEvaluator.Evaluate(snapshot);

        var finding = Assert.Single(findings);
        Assert.Equal("MCP Server", finding.Runtime);
        Assert.Equal("McpServer", finding.Category);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal(50, finding.RiskScore);
        Assert.False(finding.IsExposedNonLoopback);
        Assert.Equal("AML.T0051", finding.MitreTechnique);
    }

    [Fact]
    public void Evaluate_Should_Filter_Generic_Web_Server_False_Positives()
    {
        var snapshot = new AgentInventorySnapshotDto
        {
            AgentId = "agent-web-01",
            Hostname = "prod-web-01",
            ReceivedAtUtc = DateTimeOffset.UtcNow,
            Processes =
            [
                new InventoryProcessDto { Pid = 100, Name = "nginx", CommandLine = "nginx: master process /etc/nginx/nginx.conf", WorkingSetMb = 30 },
                new InventoryProcessDto { Pid = 200, Name = "dotnet", CommandLine = "dotnet Tum.Siem.Server.dll --urls http://0.0.0.0:8080", WorkingSetMb = 180 },
                new InventoryProcessDto { Pid = 300, Name = "node", CommandLine = "node dist/server.js --port 8000", WorkingSetMb = 110 },
                new InventoryProcessDto { Pid = 400, Name = "caddy", CommandLine = "caddy run --config /etc/caddy/Caddyfile", WorkingSetMb = 45 }
            ],
            ListeningPorts =
            [
                new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 8000, State = "LISTEN" },
                new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 8080, State = "LISTEN" },
                new InventoryPortDto { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 1234, State = "LISTEN" },
                new InventoryPortDto { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 7860, State = "LISTEN" }
            ]
        };

        var findings = ShadowAiDiscoveryEvaluator.Evaluate(snapshot);

        Assert.Empty(findings);
    }

    [Fact]
    public void SanitizeCommandLine_Should_Redact_Secrets_And_ApiKeys()
    {
        string raw = "python3 -m vllm serve --api-key sk-super-secret-123 OPENAI_API_KEY=sk-live-999 --token=tok-xyz Bearer eyJhbGciOi";
        string sanitized = SystemInventoryCollector.SanitizeCommandLine(raw);

        Assert.DoesNotContain("sk-super-secret-123", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("sk-live-999", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("tok-xyz", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJhbGciOi", sanitized, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HttpFlow_Should_Enforce_Rbac_Persist_Worm_Telemetry_And_Serve_Fleet_And_Detail_ShadowAi()
    {
        string dir = CreateTempDir("shadow_ai_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_shadow_ai_test",
                ["Auth:SigningKey"] = "shadow-ai-integration-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "ShadowAiAdmin!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(EndpointDepthController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var anonClient = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var unauthResp = await anonClient.GetAsync("/api/posture/shadow-ai");
            Assert.Equal(HttpStatusCode.Unauthorized, unauthResp.StatusCode);

            using var adminClient = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var loginResp = await adminClient.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "admin",
                Password = "ShadowAiAdmin!2026"
            });
            var login = await loginResp.Content.ReadFromJsonAsync<LoginResponse>();
            adminClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

            var enrollResp = await adminClient.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest
            {
                Hostname = "ai-shadow-host-01",
                OsPlatform = "linux",
                AgentGroup = "default"
            });
            Assert.Equal(HttpStatusCode.Created, enrollResp.StatusCode);
            var enrolled = await enrollResp.Content.ReadFromJsonAsync<EnrollAgentResponse>();
            Assert.NotNull(enrolled);
            string agentId = enrolled!.Agent.AgentId;
            string agentToken = enrolled.EnrollmentToken;

            anonClient.DefaultRequestHeaders.Add("X-Agent-Token", agentToken);
            var invResp = await anonClient.PostAsJsonAsync($"/api/agents/{agentId}/inventory", new AgentInventoryReportRequest
            {
                Hostname = "ai-shadow-host-01",
                OsDescription = "Ubuntu 24.04 LTS",
                Architecture = "X64",
                ListeningPorts =
                [
                    new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 11434, State = "LISTEN" },
                    new InventoryPortDto { Protocol = "TCP", LocalAddress = "127.0.0.1", LocalPort = 8080, State = "LISTEN" },
                    new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 80, State = "LISTEN" }
                ],
                Processes =
                [
                    new InventoryProcessDto { Pid = 1111, Name = "ollama", ExecutablePath = "/usr/local/bin/ollama", CommandLine = "ollama serve", WorkingSetMb = 900 },
                    new InventoryProcessDto { Pid = 2222, Name = "llama-server", ExecutablePath = "/opt/llama/llama-server", CommandLine = "llama-server -m /models/qwen.gguf --port 8080", WorkingSetMb = 2100 },
                    new InventoryProcessDto { Pid = 3333, Name = "nginx", ExecutablePath = "/usr/sbin/nginx", CommandLine = "nginx: master", WorkingSetMb = 24 }
                ]
            });
            Assert.Equal(HttpStatusCode.OK, invResp.StatusCode);

            var fleetShadowResp = await adminClient.GetAsync("/api/posture/shadow-ai");
            Assert.Equal(HttpStatusCode.OK, fleetShadowResp.StatusCode);
            var summary = await fleetShadowResp.Content.ReadFromJsonAsync<FleetShadowAiSummaryResponse>();
            Assert.NotNull(summary);
            Assert.Equal(1, summary!.AgentsWithShadowAi);
            Assert.Equal(2, summary.TotalFindings);
            Assert.Equal(1, summary.ExposedNonLoopbackCount);
            Assert.Equal(1, summary.CriticalCount);
            Assert.Equal(1, summary.HighCount);
            Assert.Contains(summary.Findings, f => f.Runtime == "Ollama" && f.Severity == "Critical" && f.IsExposedNonLoopback);
            Assert.Contains(summary.Findings, f => f.Runtime == "llama.cpp" && f.Severity == "High" && !f.IsExposedNonLoopback);

            var detailResp = await adminClient.GetAsync($"/api/agents/{agentId}/detail");
            Assert.Equal(HttpStatusCode.OK, detailResp.StatusCode);
            var detail = await detailResp.Content.ReadFromJsonAsync<AgentExploreDetailResponse>();
            Assert.NotNull(detail);
            Assert.Equal(2, detail!.ShadowAiFindings.Count);
            Assert.Contains(detail.RecentLogs, l => l.EventName == "SHADOW_AI.EXPOSED_ENDPOINT");
        }
        finally
        {
            if (app != null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }
            CleanupDir(dir);
        }
    }
}
