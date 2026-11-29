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
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Log.Infrastructure;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Trust.Security.Tests;

public sealed class EndpointDepthFimCveTests
{
    private sealed class StubCveService : IPostureAndCveService
    {
        public ScaBaselineReport EvaluateScaBaseline() => new();

        public Task<CveScanResponse> ScanPackagesForCvesAsync(CveScanRequest request, CancellationToken cancellationToken = default)
        {
            var results = request.Packages.Select(pkg => new PackageCveResult
            {
                Ecosystem = pkg.Ecosystem,
                Name = pkg.Name,
                Version = pkg.Version,
                VulnerabilityCount = pkg.Name == "openssl" ? 1 : 0,
                Vulnerabilities = pkg.Name == "openssl"
                    ? new[]
                    {
                        new CveVulnerabilityMatch
                        {
                            Id = "CVE-2024-0727",
                            Severity = "HIGH",
                            Summary = "OpenSSL PKCS12 parsing vulnerability",
                            ReferenceUrl = "https://osv.dev/vulnerability/CVE-2024-0727"
                        }
                    }
                    : Array.Empty<CveVulnerabilityMatch>()
            }).ToList();

            return Task.FromResult(new CveScanResponse
            {
                ScannedAtUtc = DateTimeOffset.UtcNow,
                DataSource = "OSV.dev (stubbed unit feed)",
                TotalPackagesScanned = request.Packages.Count,
                VulnerablePackagesCount = results.Count(r => r.VulnerabilityCount > 0),
                TotalVulnerabilitiesFound = results.Sum(r => r.VulnerabilityCount),
                Results = results
            });
        }
    }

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
    public async Task EndpointDepth_HttpFlow_Should_IngestInventory_FimSnapshot_RunFleetCve_ManageGroups_And_Wizard()
    {
        string dir = CreateTempDir("endpoint_depth_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_depth_test",
                ["Auth:SigningKey"] = "endpoint-depth-integration-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "DepthAdmin!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddSingleton<IPostureAndCveService, StubCveService>();
            builder.Services.AddMvcCore().AddApplicationPart(typeof(EndpointDepthController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            var loginResp = await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "admin",
                Password = "DepthAdmin!2026"
            });
            var login = await loginResp.Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

            // 1. Enroll an agent
            var enrollResp = await client.PostAsJsonAsync("/api/agents/enroll", new EnrollAgentRequest
            {
                Hostname = "prod-web-01",
                OsPlatform = "linux",
                AgentGroup = "web-servers"
            });
            Assert.Equal(HttpStatusCode.Created, enrollResp.StatusCode);
            var enrolled = await enrollResp.Content.ReadFromJsonAsync<EnrollAgentResponse>();
            Assert.NotNull(enrolled);
            string agentId = enrolled!.Agent.AgentId;
            string agentToken = enrolled.EnrollmentToken;

            // 2. Unauthenticated agent inventory POST fails closed (401)
            using var anonClient = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };
            var unauthInv = await anonClient.PostAsJsonAsync($"/api/agents/{agentId}/inventory", new AgentInventoryReportRequest());
            Assert.Equal(HttpStatusCode.Unauthorized, unauthInv.StatusCode);

            // 3. Authenticated agent ships inventory + FIM baseline snapshot
            anonClient.DefaultRequestHeaders.Add("X-Agent-Token", agentToken);
            var invResp = await anonClient.PostAsJsonAsync($"/api/agents/{agentId}/inventory", new AgentInventoryReportRequest
            {
                OsDescription = "Debian GNU/Linux 12 (bookworm)",
                Architecture = "X64",
                Hostname = "prod-web-01",
                Packages =
                [
                    new InventoryPackageDto { Ecosystem = "Debian", Name = "openssl", Version = "3.0.11-1~deb12u2", Architecture = "amd64" },
                    new InventoryPackageDto { Ecosystem = "Debian", Name = "curl", Version = "7.88.1-10+deb12u5", Architecture = "amd64" }
                ],
                ListeningPorts =
                [
                    new InventoryPortDto { Protocol = "TCP", LocalAddress = "0.0.0.0", LocalPort = 443, State = "LISTEN" }
                ],
                Processes =
                [
                    new InventoryProcessDto { Pid = 101, Name = "nginx", WorkingSetMb = 42.5 }
                ],
                NetworkInterfaces =
                [
                    new InventoryNetworkInterfaceDto { Name = "eth0", InterfaceType = "Ethernet", Status = "Up", IpAddresses = ["10.0.1.25"] }
                ]
            });
            Assert.Equal(HttpStatusCode.OK, invResp.StatusCode);

            var fimResp = await anonClient.PostAsJsonAsync($"/api/agents/{agentId}/fim-snapshot", new AgentFimSnapshotRequest
            {
                MonitoredPaths = ["/etc/nginx", "/etc/passwd"],
                TotalIndexedFiles = 2,
                Files =
                [
                    new AgentFimBaselineFileDto { FilePath = "/etc/nginx/nginx.conf", Sha256Hex = new string('a', 64), SizeBytes = 1024, LastWriteTimeUtc = DateTime.UtcNow },
                    new AgentFimBaselineFileDto { FilePath = "/etc/passwd", Sha256Hex = new string('b', 64), SizeBytes = 512, LastWriteTimeUtc = DateTime.UtcNow }
                ]
            });
            Assert.Equal(HttpStatusCode.OK, fimResp.StatusCode);

            // Also ingest one real FIM event into agent ingest endpoint
            var evResp = await anonClient.PostAsJsonAsync($"/api/agents/{agentId}/events", new AgentEventBatchRequest
            {
                Events =
                [
                    new AgentSubmittedEventDto
                    {
                        EventName = "FIM.FILE_MODIFIED",
                        Severity = "Warning",
                        Category = "SecurityThreat",
                        Message = "FIM detected content modification at '/etc/nginx/nginx.conf' (size=1024 bytes, oldSha256=aaaa, newSha256=cccc).",
                        SourcePath = "/etc/nginx/nginx.conf",
                        FileHashBefore = "aaaa",
                        FileHashAfter = "cccc"
                    }
                ]
            });
            Assert.Equal(HttpStatusCode.OK, evResp.StatusCode);

            // 4. Explore Agent detail endpoint returns complete inventory + FIM + recent logs
            var detailResp = await client.GetAsync($"/api/agents/{agentId}/detail");
            Assert.Equal(HttpStatusCode.OK, detailResp.StatusCode);
            var detail = await detailResp.Content.ReadFromJsonAsync<AgentExploreDetailResponse>();
            Assert.NotNull(detail);
            Assert.Equal(2, detail!.Inventory!.Packages.Count);
            Assert.Single(detail.Inventory.ListeningPorts);
            Assert.Equal(2, detail.FimSnapshot!.TotalIndexedFiles);
            Assert.Single(detail.RecentFimEvents);

            // 5. FIM Summary API returns centralized alerts + baselines
            var fimSummaryResp = await client.GetAsync("/api/fim/summary");
            Assert.Equal(HttpStatusCode.OK, fimSummaryResp.StatusCode);
            var fimSummary = await fimSummaryResp.Content.ReadFromJsonAsync<FimModuleSummaryResponse>();
            Assert.NotNull(fimSummary);
            Assert.Equal(1, fimSummary!.TotalAgentsReporting);
            Assert.Equal(2, fimSummary.TotalMonitoredFiles);
            Assert.Equal(1, fimSummary.ModifiedEventsCount);

            // 6. Automated Fleet CVE correlation on agent inventory
            var scanResp = await client.PostAsync($"/api/agents/{agentId}/vulnerabilities/scan", null);
            Assert.Equal(HttpStatusCode.OK, scanResp.StatusCode);
            var scanResult = await scanResp.Content.ReadFromJsonAsync<AgentVulnerabilityScanResult>();
            Assert.NotNull(scanResult);
            Assert.Equal(1, scanResult!.FindingsCount);
            Assert.Equal("CVE-2024-0727", scanResult.Findings[0].VulnerabilityId);

            var fleetCveResp = await client.GetAsync("/api/vulnerabilities/fleet");
            Assert.Equal(HttpStatusCode.OK, fleetCveResp.StatusCode);
            var fleetCve = await fleetCveResp.Content.ReadFromJsonAsync<FleetVulnerabilitySummaryResponse>();
            Assert.NotNull(fleetCve);
            Assert.Equal(1, fleetCve!.TotalAgentsScanned);
            Assert.Equal(1, fleetCve.TotalFindings);

            // 7. Agent Groups CRUD & built-in default protection
            var createGroupResp = await client.PostAsJsonAsync("/api/agent-groups", new UpsertAgentGroupRequest
            {
                Name = "dmz-nodes",
                Description = "DMZ perimeter sensors",
                FimMonitoredPaths = ["/etc/hosts", "/etc/resolv.conf"],
                HeartbeatIntervalSeconds = 15
            });
            Assert.Equal(HttpStatusCode.Created, createGroupResp.StatusCode);

            Assert.Equal(HttpStatusCode.BadRequest, (await client.DeleteAsync("/api/agent-groups/default")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await client.DeleteAsync("/api/agent-groups/dmz-nodes")).StatusCode);

            // 8. Deploy Agent Wizard API
            var wizardResp = await client.GetAsync("/api/agents/deploy-wizard?os=linux&group=web-servers");
            Assert.Equal(HttpStatusCode.OK, wizardResp.StatusCode);
            var wizard = await wizardResp.Content.ReadFromJsonAsync<DeployAgentWizardResponse>();
            Assert.NotNull(wizard);
            Assert.Equal(5, wizard!.Steps.Count);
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
