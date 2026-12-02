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
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;

namespace Tum.Trust.Security.Tests;

public sealed class WaveCComplianceAndConnectorsTests
{
    private sealed class StubConnectorHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;
        public StubConnectorHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_responder(request));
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
    public async Task CloudConnectors_Should_Block_SsrfMetadata_MaskToken_And_SyncDockerAndGitHubAuditIntoWorm()
    {
        string dir = CreateTempDir("wave_c_connectors");
        try
        {
            var worm = new TamperProofLogChain(new TumLogOptions { StorageDirectory = dir });
            using var handler = new StubConnectorHandler(req =>
            {
                if (req.RequestUri!.AbsoluteUri == "http://localhost:2375/containers/json?all=true")
                {
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(new[]
                        {
                            new { Id = "abcdef1234567890", Image = "nginx:1.27-alpine", State = "running" }
                        }), Encoding.UTF8, "application/json")
                    };
                }

                if (req.RequestUri.AbsoluteUri == "https://api.github.com/orgs/tum-sec/audit-log?per_page=25")
                {
                    Assert.Equal("ghp_real_secret_token_12345", req.Headers.Authorization?.Parameter);
                    return new HttpResponseMessage(HttpStatusCode.OK)
                    {
                        Content = new StringContent(JsonSerializer.Serialize(new[]
                        {
                            new { action = "org.enable_two_factor_requirement", actor = "sec-admin" }
                        }), Encoding.UTF8, "application/json")
                    };
                }

                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            });

            using var client = new HttpClient(handler);
            var svc = new CloudConnectorsService(
                client,
                worm,
                Options.Create(new SiemServerOptions { StorageDirectory = dir }),
                NullLogger<CloudConnectorsService>.Instance);

            // 1. SSRF cloud metadata blocked
            Assert.Throws<OidcFederationValidationException>(() => svc.UpdateConnector("aws-cloudtrail", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "http://169.254.169.254/latest/meta-data"
            }));

            // 2. GitHub PAT saved masked
            var updatedGh = svc.UpdateConnector("github-audit", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "https://api.github.com",
                TargetScope = "tum-sec",
                AccessToken = "ghp_real_secret_token_12345"
            });
            Assert.True(updatedGh.HasAccessToken);
            Assert.DoesNotContain("real_secret", updatedGh.AccessTokenMasked ?? string.Empty, StringComparison.Ordinal);

            // 3. Docker & GitHub sync ingest into WORM ledger
            var dockerSync = await svc.SyncConnectorAsync("docker");
            Assert.True(dockerSync.Success);
            Assert.Equal(1, dockerSync.EventsIngested);

            var ghSync = await svc.SyncConnectorAsync("github-audit");
            Assert.True(ghSync.Success);
            Assert.Equal(1, ghSync.EventsIngested);

            var entries = await worm.GetRecentEntriesAsync(20);
            Assert.Contains(entries, e => e.ApplicationName == "connector:docker" && e.PayloadSanitized.Contains("nginx:1.27-alpine"));
            Assert.Contains(entries, e => e.ApplicationName == "connector:github-audit");
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task WaveC_HttpEndpoints_Should_Evaluate_5_ComplianceFrameworks_And_Enforce_Rbac()
    {
        string dir = CreateTempDir("wave_c_http");
        WebApplication? app = null;
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_wave_c",
                ["Auth:SigningKey"] = "wave-c-integration-test-key-32-bytes-minimum!!",
                ["Auth:AdminPassword"] = "WaveCAdmin!2026",
                ["Auth:AuditorPassword"] = "WaveCAuditor!2026"
            });

            builder.Services.AddSiemInfrastructure(builder.Configuration);
            builder.Services.AddMvcCore().AddApplicationPart(typeof(ComplianceFrameworksController).Assembly);

            app = builder.Build();
            app.UseSiemPipeline();
            await app.StartAsync();

            using var client = new HttpClient { BaseAddress = new Uri(app.Urls.First()) };

            // 1. ComplianceAuditor can read multi-framework compliance evaluation, forbidden on connectors
            var audLogin = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "auditor",
                Password = "WaveCAuditor!2026"
            })).Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", audLogin!.Token);

            var fwResp = await client.GetAsync("/api/compliance/frameworks");
            Assert.Equal(HttpStatusCode.OK, fwResp.StatusCode);
            var frameworks = await fwResp.Content.ReadFromJsonAsync<MultiFrameworkComplianceResponse>();
            Assert.NotNull(frameworks);
            Assert.Equal(11, frameworks!.Frameworks.Count);   // 6 security frameworks (incl. ISO/IEC 27001) + the 5-framework AI readiness pack
            var iso = frameworks.Frameworks.Single(f => f.FrameworkId == "iso-27001");
            Assert.Contains("not a certification", iso.Description, StringComparison.Ordinal);
            Assert.Equal(new[] { "A.5.15", "A.5.33", "A.8.12", "A.8.15", "A.8.16", "A.8.17", "A.8.24", "A.8.8" }, iso.Controls.Select(c => c.ControlId));
            var clockControl = iso.Controls.Single(c => c.ControlId == "A.8.17");
            // Network-independent: unsynchronized or unconfigured time is never reported as a Pass.
            Assert.Contains("NTP", clockControl.Evidence, StringComparison.Ordinal);
            Assert.True(clockControl.Status != "Pass" || clockControl.Evidence.Contains("synchronized=True", StringComparison.Ordinal));
            Assert.Contains("HSM key custody: not integrated", iso.Controls.Single(c => c.ControlId == "A.8.24").Evidence, StringComparison.Ordinal);
            foreach (string id in new[] { "th-pdpc-ai", "eu-ai-act", "iso-42001", "nist-ai-600-1", "owasp-llm-top10" })
            {
                var ai = frameworks.Frameworks.Single(f => f.FrameworkId == id);
                Assert.Contains("not a legal assessment or certification", ai.Description, StringComparison.Ordinal);
                Assert.NotEmpty(ai.Controls);
            }
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "pci-dss");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "gdpr");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "hipaa");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "nist-800-53");
            Assert.Contains(frameworks.Frameworks, f => f.FrameworkId == "tsc");

            Assert.Equal(HttpStatusCode.Forbidden, (await client.GetAsync("/api/integrations/connectors")).StatusCode);

            // 2. Admin can inspect connectors and SSRF put is rejected with 400
            client.DefaultRequestHeaders.Authorization = null;
            var adminLogin = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest
            {
                Username = "admin",
                Password = "WaveCAdmin!2026"
            })).Content.ReadFromJsonAsync<LoginResponse>();
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin!.Token);

            var connResp = await client.GetAsync("/api/integrations/connectors");
            Assert.Equal(HttpStatusCode.OK, connResp.StatusCode);
            var list = await connResp.Content.ReadFromJsonAsync<List<CloudConnectorDto>>();
            Assert.NotNull(list);
            Assert.Equal(5, list!.Count);

            var ssrfResp = await client.PutAsJsonAsync("/api/integrations/connectors/aws-cloudtrail", new UpdateCloudConnectorRequest
            {
                Enabled = true,
                EndpointUrl = "http://169.254.169.254/latest/meta-data"
            });
            Assert.Equal(HttpStatusCode.BadRequest, ssrfResp.StatusCode);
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

    [Theory]
    [InlineData("AI Agent Tool Abuse", true)]
    [InlineData("LLM Prompt Injection", true)]
    [InlineData("LLM01 jailbreak attempt", true)]
    [InlineData("Shadow AI/ML endpoint", true)]
    [InlineData("Suspicious AI", true)]
    [InlineData("DUBAI network scan", false)]
    [InlineData("Mail relay abuse", false)]
    [InlineData("AIRFLOW DAG tampering", false)]
    [InlineData("Brute force", false)]
    public void Ai_Coverage_Counts_Only_Whole_AI_Or_LLM_Title_Tokens(string title, bool expected)
        => Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.ComplianceFrameworksService.IsAiTitle(title));

    [Theory]
    [InlineData("atlas.ai.prompt_injection", true)]
    [InlineData("ai_security", true)]
    [InlineData("owasp.llm-top10", true)]
    [InlineData("tum.provenance.ai-suggested", false)]   // who wrote the rule, not AI attack coverage
    [InlineData("attack.reconnaissance", false)]
    public void Ai_Coverage_Tags_Exclude_Provenance(string tag, bool expected)
        => Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.ComplianceFrameworksService.IsAiTag(tag));

    [Theory]
    [InlineData("1\n", true)]
    [InlineData("0\n", false)]
    [InlineData(null, null)]
    public void Linux_Fips_Mode_Is_Read_From_The_Kernel_Flag(string? flag, bool? expected)
    {
        if (!OperatingSystem.IsLinux())
        {
            return;   // the kernel flag only exists on Linux; Windows reads the registry policy
        }

        Assert.Equal(expected, Tum.Siem.Infrastructure.Operations.CryptoPosture.OsFipsModeEnabled(_ => flag));
    }
}
