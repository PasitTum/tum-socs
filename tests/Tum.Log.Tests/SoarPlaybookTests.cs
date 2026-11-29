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
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Alerts;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Risk;
using Tum.Trust.Security.Core.Models.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>SOAR playbooks: alert triggers, approval-gated containment, ordered steps, SLA escalation, WORM audit.</summary>
public sealed class SoarPlaybookTests : IAsyncLifetime
{
    private sealed class Clock(DateTimeOffset start) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = start;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class Webhook : HttpMessageHandler
    {
        public List<string> Bodies { get; } = new();
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Bodies.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            return new HttpResponseMessage(Status);
        }
    }

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class Recorder : IAlertDispatcher
    {
        public List<AlertNotification> Sent { get; } = new();
        public int Result { get; set; } = 1;
        public void RegisterChannel(AlertChannelConfig channel) { }
        public Task<int> DispatchAlertAsync(AlertNotification alert, CancellationToken cancellationToken = default)
        {
            Sent.Add(alert);
            return Task.FromResult(Result);
        }
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 4, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "soar_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;

    private static SoarPlaybookDto Containment => new()
    {
        Id = "sqli-block",
        Name = "Block SQLi source",
        Trigger = new SoarTriggerDto { RuleIds = ["web-sqli"], MinSeverity = "High" },
        Steps = [new SoarStepDto { Action = SoarActionKinds.BlockIp, Target = SoarTargets.ClientIp }, new SoarStepDto { Action = SoarActionKinds.RevokeSessions, Target = SoarTargets.User }],
        SlaMinutes = 15,
        WebhookUrl = "https://soar.example.test/hook"
    };

    private static AlertNotification SqliAlert(RiskSeverityBand band = RiskSeverityBand.High) => new()
    {
        Title = "SQLi from 203.0.113.9",
        SeverityBand = band,
        ClientIp = "203.0.113.9",
        StandardAction = "BLOCK",
        MatchedRules = [new SigmaMatchResult { RuleId = "web-sqli" }],
        LogEntry = new TumLogEntry { UserId = "mallory", ApplicationName = "agent:web-01" }
    };

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = "nonexistent_rules_soar",
            ["Auth:SigningKey"] = "soar-playbook-signing-key-32-bytes-minimum!!!!!",
            ["Auth:AdminPassword"] = "SoarAdmin!2026",
            ["Auth:AuditorPassword"] = "SoarAudit!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(SoarController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();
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

    /// <summary>Wraps the real ledger; AppendEntryAsync throws while <see cref="FailAppends"/> is set.</summary>
    public class FlakyLedger : System.Reflection.DispatchProxy
    {
        public ITamperProofLogStorage Inner { get; set; } = null!;
        public bool FailAppends { get; set; }

        protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args)
        {
            if (FailAppends && targetMethod!.Name == nameof(ITamperProofLogStorage.AppendEntryAsync))
            {
                throw new IOException("ledger unavailable");
            }

            try
            {
                return targetMethod!.Invoke(Inner, args);
            }
            catch (System.Reflection.TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }

    private (SoarPlaybookService Soar, SoarTriggerDispatcher Dispatcher, Recorder Channels, Webhook Hook, Clock Clock) Build(string? dir = null, ITamperProofLogStorage? ledger = null)
    {
        var hook = new Webhook();
        var clock = new Clock(T0);
        var soar = new SoarPlaybookService(ledger ?? _app!.Services.GetRequiredService<ITamperProofLogStorage>(), new Factory(hook),
            Options.Create(new SiemServerOptions { StorageDirectory = dir ?? Path.Combine(_dir, Guid.NewGuid().ToString("N")) }), NullLogger<SoarPlaybookService>.Instance, clock);
        var channels = new Recorder();
        return (soar, new SoarTriggerDispatcher(channels, soar, NullLogger<SoarTriggerDispatcher>.Instance), channels, hook, clock);
    }

    [Fact]
    public async Task A_Matching_Alert_Waits_For_A_Justified_Approval_Then_Runs_Steps_In_Order()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");

        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = Assert.Single(soar.GetRuns());
        Assert.Equal(SoarRunStatuses.AwaitingApproval, run.Status);
        Assert.Empty(hook.Bodies);                                               // nothing runs before approval

        await Assert.ThrowsAsync<ArgumentException>(() => soar.ApproveAsync(run.Id, "analyst", "ok"));
        var done = await soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Completed, done.Status);
        Assert.Equal(2, hook.Bodies.Count);
        Assert.Contains("\"action\":\"block-ip\"", hook.Bodies[0], StringComparison.Ordinal);
        Assert.Contains("\"target\":\"203.0.113.9\"", hook.Bodies[0], StringComparison.Ordinal);
        Assert.Contains("\"target\":\"mallory\"", hook.Bodies[1], StringComparison.Ordinal);
        await Assert.ThrowsAsync<InvalidOperationException>(() => soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs"));

        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(100);
        Assert.Contains(ledger, e => e.EventName == "SOAR.APPROVED" && e.UserId == "analyst" && e.PayloadSanitized.Contains(run.Id, StringComparison.Ordinal));
        Assert.Equal(2, ledger.Count(e => e.EventName == "SOAR.STEP" && e.PayloadSanitized.Contains(run.Id, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Lower_Severity_Other_Rules_And_Soar_Own_Alerts_Do_Not_Trigger()
    {
        var (soar, dispatcher, _, _, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");

        await dispatcher.DispatchAlertAsync(SqliAlert(RiskSeverityBand.Medium));
        var other = SqliAlert();
        other.MatchedRules = [new SigmaMatchResult { RuleId = "something-else" }];
        await dispatcher.DispatchAlertAsync(other);
        var own = SqliAlert();
        own.StandardAction = "SOAR_NOTIFY";
        await dispatcher.DispatchAlertAsync(own);

        Assert.Empty(soar.GetRuns());
    }

    [Fact]
    public async Task A_Failed_Step_Stops_The_Rest_And_The_Run_Fails()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        hook.Status = HttpStatusCode.BadGateway;
        await dispatcher.DispatchAlertAsync(SqliAlert());

        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Single(hook.Bodies);
        Assert.Single(run.Results);
    }

    [Fact]
    public async Task An_Unapproved_Run_Is_Escalated_Once_After_Its_Sla()
    {
        var (soar, dispatcher, channels, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());

        clock.Now = T0.AddMinutes(10);
        Assert.Equal(0, await soar.EscalateOverdueAsync());
        clock.Now = T0.AddMinutes(16);
        Assert.Equal(1, await soar.EscalateOverdueAsync());
        Assert.Equal(0, await soar.EscalateOverdueAsync());

        Assert.Single(channels.Sent, a => a.StandardAction.StartsWith("SOAR_SLA_ESCALATION", StringComparison.Ordinal) && a.SeverityBand == RiskSeverityBand.Critical);
        Assert.True(soar.GetRuns()[0].Escalated);
        Assert.Equal(SoarRunStatuses.AwaitingApproval, soar.GetRuns()[0].Status);   // still approvable
    }

    [Fact]
    public async Task A_Notify_Only_Playbook_Runs_Without_Approval()
    {
        var (soar, dispatcher, channels, hook, _) = Build();
        soar.UpsertPlaybook(new SoarPlaybookDto
        {
            Id = "page-oncall", Name = "Page on-call", RequiresApproval = false,
            Trigger = new SoarTriggerDto { StandardActions = ["IDENTITY_RBA"] },
            Steps = [new SoarStepDto { Action = SoarActionKinds.Notify, Target = SoarTargets.User }]
        }, "admin");
        var alert = SqliAlert();
        alert.StandardAction = "IDENTITY_RBA";

        await dispatcher.DispatchAlertAsync(alert);

        Assert.Equal(SoarRunStatuses.Completed, Assert.Single(soar.GetRuns()).Status);
        Assert.Contains(channels.Sent, a => a.StandardAction == "SOAR_NOTIFY");
        Assert.Empty(hook.Bodies);
    }

    [Theory]
    [InlineData(null, true, "https webhook")]                                    // containment without a webhook
    [InlineData("http://soar.example.test/hook", true, "https webhook")]         // cleartext to a remote host
    [InlineData("https://soar.example.test/hook", false, "must require analyst approval")]
    public void Unsafe_Playbooks_Are_Rejected(string? webhook, bool requiresApproval, string message)
    {
        var (soar, _, _, _, _) = Build();
        var ex = Assert.Throws<ArgumentException>(() => soar.UpsertPlaybook(Containment with { WebhookUrl = webhook, RequiresApproval = requiresApproval }, "admin"));
        Assert.Contains(message, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Playbooks_Persist_Across_Restarts()
    {
        string dir = Path.Combine(_dir, "persist");
        Build(dir).Soar.UpsertPlaybook(Containment, "admin");
        Assert.Equal("sqli-block", Assert.Single(Build(dir).Soar.GetPlaybooks()).Id);
    }

    [Fact]
    public async Task Only_Incident_Writers_Approve_And_Only_Alert_Managers_Define_Playbooks()
    {
        using var auditor = new HttpClient { BaseAddress = new Uri(_app!.Urls.First()) };
        var login = await (await auditor.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "auditor", Password = "SoarAudit!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        auditor.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login!.Token);

        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PutAsJsonAsync("/api/soar/playbooks/x1", Containment)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await auditor.PostAsJsonAsync("/api/soar/runs/abc/approve", new { justification = "auditor tries to run containment" })).StatusCode);

        using var admin = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var adminLogin = await (await admin.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "SoarAdmin!2026" }))
            .Content.ReadFromJsonAsync<LoginResponse>();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", adminLogin!.Token);
        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsJsonAsync("/api/soar/playbooks/sqli-block", Containment)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync("/api/soar/playbooks/bad", Containment with { WebhookUrl = null })).StatusCode);
    }

    [Fact]
    public void A_Failed_Save_Leaves_The_Live_Configuration_Unchanged()
    {
        string dir = Path.Combine(_dir, "readonly");
        var (soar, _, _, _, _) = Build(dir);
        Directory.CreateDirectory(Path.Combine(dir, "soar_playbooks.json.tmp"));   // the temp file can't be written

        Assert.ThrowsAny<Exception>(() => soar.UpsertPlaybook(Containment, "admin"));   // IOException or UnauthorizedAccessException by platform
        Assert.Empty(soar.GetPlaybooks());
    }

    [Theory]
    [InlineData("agent:web-01", "web-01")]
    [InlineData("sshd", null)]
    [InlineData("nginx", null)]
    [InlineData("agent:", null)]
    public void Only_Agent_Sourced_Alerts_Name_A_Host(string applicationName, string? host)
        => Assert.Equal(host, SoarPlaybookService.HostOf(new TumLogEntry { ApplicationName = applicationName }));

    [Fact]
    public async Task Approval_Executes_The_Definition_The_Alert_Triggered_Not_A_Later_Edit()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        var run = soar.GetRuns()[0];

        soar.UpsertPlaybook(Containment with { Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host }] }, "admin");
        var done = await soar.ApproveAsync(run.Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(2, hook.Bodies.Count);                                      // block-ip + revoke-sessions, as triggered
        Assert.DoesNotContain(hook.Bodies, b => b.Contains("isolate-host", StringComparison.Ordinal));
        Assert.Equal(64, done.DefinitionSha256.Length);
        var ledger = await _app!.Services.GetRequiredService<ITamperProofLogStorage>().GetRecentEntriesAsync(100);
        Assert.Contains(ledger, e => e.EventName == "SOAR.APPROVED" && e.PayloadSanitized.Contains(done.DefinitionSha256, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_Refused_Decision_Record_Puts_The_Run_Back_To_Awaiting_Approval()
    {
        var ledger = System.Reflection.DispatchProxy.Create<ITamperProofLogStorage, FlakyLedger>();
        var control = (FlakyLedger)(object)ledger;
        control.Inner = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        var (soar, dispatcher, _, hook, _) = Build(ledger: ledger);
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        string id = soar.GetRuns()[0].Id;

        control.FailAppends = true;
        await Assert.ThrowsAsync<IOException>(() => soar.ApproveAsync(id, "analyst", "Confirmed SQLi in WAF logs"));
        Assert.Equal(SoarRunStatuses.AwaitingApproval, soar.GetRuns()[0].Status);
        Assert.Empty(hook.Bodies);

        control.FailAppends = false;
        Assert.Equal(SoarRunStatuses.Completed, (await soar.ApproveAsync(id, "analyst", "Confirmed SQLi in WAF logs")).Status);
    }

    [Fact]
    public async Task An_Undelivered_Escalation_Stays_Eligible()
    {
        var (soar, dispatcher, channels, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        clock.Now = T0.AddMinutes(16);

        channels.Result = 0;                                                     // no channel took it
        Assert.Equal(0, await soar.EscalateOverdueAsync());
        Assert.False(soar.GetRuns()[0].Escalated);

        channels.Result = 1;
        Assert.Equal(1, await soar.EscalateOverdueAsync());
        Assert.True(soar.GetRuns()[0].Escalated);
    }

    [Fact]
    public async Task Live_Runs_Are_Bounded_And_Never_Evicted()
    {
        var (soar, dispatcher, _, _, _) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        for (int i = 0; i < SoarPlaybookService.MaxRuns + 5; i++)
        {
            await dispatcher.DispatchAlertAsync(SqliAlert());
        }

        var runs = soar.GetRuns();
        Assert.Equal(SoarPlaybookService.MaxRuns, runs.Count);                   // admission stops at the bound
        Assert.All(runs, r => Assert.Equal(SoarRunStatuses.AwaitingApproval, r.Status));
    }

    [Fact]
    public void An_Isolate_Host_Step_Must_Target_The_Host()
    {
        var (soar, _, _, _, _) = Build();
        var ex = Assert.Throws<ArgumentException>(() => soar.UpsertPlaybook(Containment with
        {
            Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.ClientIp }]
        }, "admin"));
        Assert.Contains("must target the host", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Isolation_Fails_Without_An_Agent_Host_Instead_Of_Using_The_Client_Ip()
    {
        var (soar, dispatcher, _, hook, _) = Build();
        soar.UpsertPlaybook(Containment with { Steps = [new SoarStepDto { Action = SoarActionKinds.IsolateHost, Target = SoarTargets.Host }] }, "admin");
        var alert = SqliAlert();
        alert.LogEntry = new TumLogEntry { UserId = "mallory", ApplicationName = "nginx" };   // not agent-sourced
        await dispatcher.DispatchAlertAsync(alert);

        var run = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Failed, run.Status);
        Assert.Empty(hook.Bodies);
        Assert.Contains("no host", run.Results[0].Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_Escalated_Run_Stays_Marked_Escalated_After_It_Completes()
    {
        var (soar, dispatcher, _, _, clock) = Build();
        soar.UpsertPlaybook(Containment, "admin");
        await dispatcher.DispatchAlertAsync(SqliAlert());
        clock.Now = T0.AddMinutes(16);
        Assert.Equal(1, await soar.EscalateOverdueAsync());

        var done = await soar.ApproveAsync(soar.GetRuns()[0].Id, "analyst", "Confirmed SQLi in WAF logs");

        Assert.Equal(SoarRunStatuses.Completed, done.Status);
        Assert.True(done.Escalated);
        Assert.True(soar.GetRuns()[0].Escalated);
    }
}
