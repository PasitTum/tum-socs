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
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>AI containment recommendations need an authorized, justified human approval and are WORM-audited.</summary>
public sealed class ContainmentApprovalTests : IAsyncLifetime
{
    private const string ModelOutput = """
        {"summary":"SQLi from one source","severityAssessment":"High","confidence":"High",
         "containment":[
           {"action":"block-indicator","target":"203.0.113.66","reason":"source of the UNION SELECT probes"},
           {"action":"revoke-session","target":"svc-report","reason":"account used by the attacker"},
           {"action":"rm -rf /","target":"everything","reason":"not an allowed action"},
           {"action":"isolate-host","target":"","reason":"empty target"}
         ]}
        """;

    private sealed class StubAnalyzer : IAiThreatAnalyzerService
    {
        public AiThreatAnalysisResponse Response { get; set; } = new();
        public Task<AiThreatAnalysisResponse> AnalyzeAsync(AnalyzeAttackRequest request, CancellationToken cancellationToken = default, string? actor = null)
            => Task.FromResult(Response);
        public AiProviderConfigResponse GetConfig() => throw new NotSupportedException();
        public Task<AiProviderConfigResponse> UpdateConfigAsync(UpdateAiProviderConfigRequest request, CancellationToken cancellationToken = default, string? actor = null) => throw new NotSupportedException();
        public Task<AiConnectionTestResponse> TestConnectionAsync(UpdateAiProviderConfigRequest? overrideRequest = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class RecordingExecutor : IContainmentExecutor
    {
        public List<ContainmentProposalDto> Executed { get; } = new();
        public Task<ContainmentExecutionResult> ExecuteAsync(ContainmentProposalDto proposal, CancellationToken cancellationToken = default)
        {
            Executed.Add(proposal);
            return Task.FromResult(new ContainmentExecutionResult(true, $"playbook ran for {proposal.Action}"));
        }
    }

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "containment_" + Guid.NewGuid().ToString("N"));
    private readonly StubAnalyzer _analyzer = new();
    private readonly RecordingExecutor _executor = new();
    private WebApplication? _app;

    internal static AiThreatAnalysisResponse Parse(string raw)
        => (AiThreatAnalysisResponse)typeof(AiThreatAnalyzerService)
            .GetMethod("ParseModelAnalysisOutput", BindingFlags.NonPublic | BindingFlags.Static, [typeof(string), typeof(string), typeof(string), typeof(bool), typeof(int), typeof(long), typeof(bool)])!
            .Invoke(null, [raw, "ollama", "m", true, 1, 1L, true])!;

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_containment",
            ["Auth:SigningKey"] = "containment-test-signing-key-32-bytes-minimum!!!",
            ["Auth:AdminPassword"] = "ContainAdmin!2026",
            ["Auth:AuditorPassword"] = "ContainAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddSingleton<IAiThreatAnalyzerService>(_analyzer);
        builder.Services.AddSingleton<IContainmentExecutor>(_executor);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(ContainmentController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
        _analyzer.Response = Parse(ModelOutput) with { PromptSha256 = new string('a', 64) };
    }

    public async Task DisposeAsync()
    {
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private async Task<HttpClient> Login(string user, string password)
    {
        var client = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var login = await (await client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = user, Password = password }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);
        return client;
    }

    [Fact]
    public void Only_Allowlisted_Actions_With_A_Target_Survive_Parsing()
    {
        var proposals = Parse(ModelOutput).ContainmentProposals;

        Assert.Equal(new[] { ContainmentActionKinds.BlockIndicator, ContainmentActionKinds.RevokeSession }, proposals.Select(p => p.Action));
        Assert.Equal("203.0.113.66", proposals[0].Target);
    }

    [Fact]
    public async Task Ai_Output_Only_Creates_Pending_Proposals_And_Execution_Waits_For_A_Justified_Approval()
    {
        using var admin = await Login("admin", "ContainAdmin!2026");
        var analysis = await (await admin.PostAsJsonAsync("/api/ai/analyze", new { logId = (string?)null }))
            .Content.ReadFromJsonAsync<AiThreatAnalysisResponse>();

        Assert.Equal(2, analysis!.ContainmentProposals.Count);
        Assert.All(analysis.ContainmentProposals, p =>
        {
            Assert.Equal(ContainmentStatuses.Pending, p.Status);
            Assert.Equal(64, p.RecommendationDigest.Length);
            Assert.False(string.IsNullOrEmpty(p.BlastRadius));
        });
        Assert.Empty(_executor.Executed);                                        // the model's output alone ran nothing

        string id = analysis.ContainmentProposals[0].Id;
        var noJustification = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "ok" });
        Assert.Equal(HttpStatusCode.BadRequest, noJustification.StatusCode);
        Assert.Empty(_executor.Executed);

        var approved = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "Confirmed SQLi source in WAF and app logs" });
        Assert.Equal(HttpStatusCode.OK, approved.StatusCode);
        var decided = await approved.Content.ReadFromJsonAsync<ContainmentProposalDto>();
        Assert.Equal(ContainmentStatuses.Executed, decided!.Status);
        Assert.Equal("admin", decided.DecidedBy);
        Assert.Single(_executor.Executed);

        var again = await admin.PostAsJsonAsync($"/api/containment/proposals/{id}/approve", new { justification = "Confirmed SQLi source in WAF and app logs" });
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Single(_executor.Executed);

        string other = analysis.ContainmentProposals[1].Id;
        var rejected = await (await admin.PostAsJsonAsync($"/api/containment/proposals/{other}/reject", new { justification = "Service account is shared; rotate instead" }))
            .Content.ReadFromJsonAsync<ContainmentProposalDto>();
        Assert.Equal(ContainmentStatuses.Rejected, rejected!.Status);
        Assert.Single(_executor.Executed);

        // Both decisions are in the WORM ledger with operator, digest and justification.
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(50);
        var approvedEntry = Assert.Single(ledger, e => e.EventName == "CONTAINMENT.APPROVED");
        Assert.Equal("admin", approvedEntry.UserId);
        Assert.Contains(decided.RecommendationDigest, approvedEntry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Contains("Confirmed SQLi source", approvedEntry.PayloadSanitized, StringComparison.Ordinal);
        Assert.Single(ledger, e => e.EventName == "CONTAINMENT.REJECTED" && e.PayloadSanitized.Contains("rotate instead", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Role_Without_Incident_Write_Cannot_Approve()
    {
        using var admin = await Login("admin", "ContainAdmin!2026");
        var analysis = await (await admin.PostAsJsonAsync("/api/ai/analyze", new { logId = (string?)null }))
            .Content.ReadFromJsonAsync<AiThreatAnalysisResponse>();

        using var auditor = await Login("auditor", "ContainAudit!2026");
        var attempt = await auditor.PostAsJsonAsync($"/api/containment/proposals/{analysis!.ContainmentProposals[0].Id}/approve",
            new { justification = "Auditor trying to execute containment" });

        Assert.Equal(HttpStatusCode.Forbidden, attempt.StatusCode);
        Assert.Empty(_executor.Executed);
    }

    [Fact]
    public async Task Without_An_Executor_An_Approval_Is_Recorded_But_Not_Executed()
    {
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var service = new ContainmentApprovalService(storage);
        var registered = await service.RegisterAsync(Parse(ModelOutput), "analyst");

        var decided = await service.ApproveAsync(registered.ContainmentProposals[0].Id, "analyst", "Approved during incident bridge call");

        Assert.Equal(ContainmentStatuses.ApprovedAwaitingExecutor, decided.Status);
        Assert.Contains("not executed", decided.Outcome, StringComparison.Ordinal);
    }
}
