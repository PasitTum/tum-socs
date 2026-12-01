// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Built-in hunts over the query store: history beyond the recent window, H1/H2 campaigns, no autonomous action.</summary>
public sealed class AutonomousHuntTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 2, 10, 0, 0, TimeSpan.Zero);
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "hunt_" + Guid.NewGuid().ToString("N"));
    private readonly List<TumLogEntry> _events = new();
    private readonly PagingStore _store;
    private readonly RecordingContainment _containment = new();

    public AutonomousHuntTests()
    {
        Directory.CreateDirectory(_dir);
        _store = new PagingStore(_events);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    /// <summary>A query store over a list, using the real query engine, recording the pages asked for.</summary>
    private sealed class PagingStore(List<TumLogEntry> events) : ILogQueryStore
    {
        private readonly EventQueryEngine _engine = new();
        public List<int> Offsets { get; } = new();
        public bool Fail { get; set; }

        public Task<EventQueryResult> QueryAsync(EventQueryRequest request, CancellationToken cancellationToken = default)
        {
            if (Fail)
            {
                throw new LogStoreUnavailableException("ClickHouse query failed (503).");
            }

            Offsets.Add(request.Offset);
            var result = _engine.ExecuteQuery(events, request);
            result.Backend = "ClickHouse";
            return Task.FromResult(result);
        }
    }

    /// <summary>Records proposals; nothing is ever approved or executed by the hunt.</summary>
    private sealed class RecordingContainment : IContainmentApprovalService
    {
        public List<ContainmentProposalDto> Registered { get; } = new();
        public int Decisions { get; private set; }

        public Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
        {
            var withIds = analysis.ContainmentProposals.Select(p => p with { Id = Guid.NewGuid().ToString("N"), Status = ContainmentStatuses.Pending, RequestedBy = requestedBy }).ToList();
            Registered.AddRange(withIds);
            return Task.FromResult(analysis with { ContainmentProposals = withIds });
        }

        public IReadOnlyList<ContainmentProposalDto> List(string? status = null) => Registered;
        public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) { Decisions++; throw new InvalidOperationException(); }
        public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default) { Decisions++; throw new InvalidOperationException(); }
    }

    private AutonomousHuntService Service() => new(_store, _containment, Path.Combine(_dir, "hunt_runs.jsonl"));

    private static TumLogEntry Web(DateTimeOffset at, string host, string path, long bytes) => new()
    {
        TimestampUtc = at, EventName = "HTTP.REQUEST", HttpMethod = "POST", RequestPath = path, StatusCode = 200, ClientIp = "198.51.100.20",
        Attributes = new() { [TumLogAttributes.Hostname] = host, [TumLogAttributes.BytesReceived] = bytes.ToString(System.Globalization.CultureInfo.InvariantCulture) }
    };

    private static TumLogEntry Allow(DateTimeOffset at, string host, string dst) => new()
    {
        TimestampUtc = at, EventName = "FIREWALL.ALLOW", ClientIp = "10.0.0.5",
        Attributes = new() { [TumLogAttributes.Hostname] = host, [TumLogAttributes.DestinationIp] = dst, [TumLogAttributes.DestinationPort] = "443" }
    };

    /// <summary>Background noise: more events than the 800-entry recent window, all before the campaign.</summary>
    private void Noise(int count)
    {
        for (int i = 0; i < count; i++)
        {
            _events.Add(Allow(T0.AddHours(-5).AddSeconds(i), "web-01", "203.0.113.10"));   // a common destination
        }
    }

    [Fact]
    public async Task H1_Finds_An_Upload_Followed_By_Egress_To_A_Rare_Destination_Beyond_The_Recent_Window()
    {
        Noise(2_500);
        _events.Add(Web(T0, "web-01", "/wp-content/uploads/x.php", 4_000_000));
        _events.Add(Allow(T0.AddMinutes(4), "web-01", "192.0.2.77"));                 // rare, in time: the campaign
        _events.Add(Allow(T0.AddMinutes(4), "web-01", "203.0.113.10"));               // common destination: not a lead
        _events.Add(Allow(T0.AddMinutes(30), "web-01", "192.0.2.88"));                // rare but too late
        _events.Add(Allow(T0.AddMinutes(4), "web-02", "192.0.2.99"));                 // another host
        _events.Add(Web(T0.AddMinutes(1), "web-03", "/upload.php", 2_000));           // small POST: not oversized
        _events.Add(Allow(T0.AddMinutes(2), "web-03", "192.0.2.55"));

        var run = await Service().RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-6), T0.AddHours(1), "manual", "analyst");

        var finding = Assert.Single(run.Findings);
        Assert.Equal("192.0.2.77", finding.Entity);
        Assert.Equal("completed", run.Status);
        Assert.True(run.EventsScanned > 800);                                          // history, not the recent window
        Assert.Contains(2_000, _store.Offsets);                                        // paged through the store

        var proposal = Assert.Single(_containment.Registered);
        Assert.Equal((ContainmentActionKinds.BlockIndicator, "192.0.2.77", ContainmentStatuses.Pending), (proposal.Action, proposal.Target, proposal.Status));
        Assert.Equal(proposal.Id, finding.ProposedContainmentId);
        Assert.Equal(0, _containment.Decisions);                                       // nothing approved or executed
    }

    [Fact]
    public async Task H1_Proposes_A_Block_Once_A_Day_Per_Destination()
    {
        _events.Add(Web(T0, "web-01", "/api/upload.jsp", 2_000_000));
        _events.Add(Allow(T0.AddMinutes(2), "web-01", "192.0.2.77"));
        var service = Service();

        var first = await service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null);
        var second = await service.RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0.AddHours(1), "schedule", null);

        Assert.NotNull(Assert.Single(first.Findings).ProposedContainmentId);
        Assert.Null(Assert.Single(second.Findings).ProposedContainmentId);
        Assert.Single(_containment.Registered);
    }

    [Fact]
    public async Task H2_Finds_An_Auth_Burst_During_An_Outage_With_The_OAuth_Anomalies_Around_It()
    {
        for (int i = 0; i < 288; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddDays(-1).AddMinutes(i * 5), EventName = "AUTH.FAILED", UserId = "u" + (i % 7) });   // ~1 per bucket baseline
        }

        _events.Add(new TumLogEntry { TimestampUtc = T0, EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "Exchange Online outage" });
        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(20).AddSeconds(i), EventName = "AUTH.FAILED", UserId = "victim" + i });
        }

        _events.Add(new TumLogEntry { TimestampUtc = T0.AddMinutes(25), EventName = "OAUTH.CONSENT.GRANTED", PayloadSanitized = "oauth consent to unverified app" });

        var run = await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(2), "manual", "analyst");

        var finding = Assert.Single(run.Findings);
        Assert.Equal("MicrosoftGraph", finding.Entity);
        Assert.Contains("1 OAuth/phishing", finding.Summary, StringComparison.Ordinal);
        Assert.True(finding.EvidenceLogIds.Count > 10);
        Assert.Empty(_containment.Registered);                                         // H2 only reports
    }

    [Fact]
    public async Task H2_Stays_Quiet_For_An_Outage_Without_A_Burst_And_A_Burst_Without_An_Outage()
    {
        _events.Add(new TumLogEntry { TimestampUtc = T0, EventName = "CLOUD.SERVICE.OUTAGE", ApplicationName = "MicrosoftGraph", PayloadSanitized = "outage" });
        for (int i = 0; i < 40; i++)
        {
            _events.Add(new TumLogEntry { TimestampUtc = T0.AddHours(5).AddSeconds(i), EventName = "AUTH.FAILED" });   // hours later
        }

        var run = await Service().RunAsync(HuntTemplates.OutageAuthBurst, T0.AddHours(-1), T0.AddHours(6), "manual", null);
        Assert.Empty(run.Findings);
    }

    [Fact]
    public async Task Runs_Are_Audited_On_Disk_And_A_Store_Outage_Is_Recorded_Not_Hidden()
    {
        _store.Fail = true;
        var failed = await Service().RunAsync(HuntTemplates.WebUploadThenRareEgress, T0.AddHours(-1), T0, "schedule", null);
        Assert.Equal("failed", failed.Status);
        Assert.Contains("503", failed.Error, StringComparison.Ordinal);

        var reloaded = Service().ListRuns();   // a new instance reads the audit file
        Assert.Equal(failed.Id, Assert.Single(reloaded).Id);
        Assert.Null(reloaded[0].TenantId);
    }

    [Theory]
    [InlineData("h9-unknown", 1)]
    [InlineData(HuntTemplates.OutageAuthBurst, 0)]
    [InlineData(HuntTemplates.OutageAuthBurst, 8 * 24)]
    public async Task Bad_Requests_Are_Refused(string template, int hours)
        => await Assert.ThrowsAsync<ArgumentException>(() => Service().RunAsync(template, T0, T0.AddHours(hours), "manual", null));

    [Fact]
    public async Task The_Worker_Runs_Every_Template_And_The_Permission_Is_Analyst_Level()
    {
        var service = Service();
        await new AutonomousHuntWorker(service, TimeSpan.FromMinutes(15), Microsoft.Extensions.Logging.Abstractions.NullLogger<AutonomousHuntWorker>.Instance)
            .RunAllOnceAsync(CancellationToken.None);

        Assert.Equal(HuntTemplates.All.OrderBy(t => t), service.ListRuns().Select(r => r.Template).OrderBy(t => t));
        Assert.All(service.ListRuns(), r => Assert.Equal("schedule", r.Trigger));
        var permission = Assert.Single(SiemPermissions.Catalog, p => p.Code == SiemPermissions.HuntingRun);
        Assert.DoesNotContain(Tum.Siem.Domain.Entities.Identity.AdminUserRoles.ComplianceAuditor, permission.DefaultRoles);
    }
}
