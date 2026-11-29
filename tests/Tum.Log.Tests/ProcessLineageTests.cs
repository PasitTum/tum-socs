// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Process lineage links service -> LotL tool -> credential read -> outbound connection, whatever tools are used.</summary>
public sealed class ProcessLineageTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 3, 0, 0, TimeSpan.Zero);

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static TumLogEntry E(string name, string payload, int second, string host = "agent:web-01")
        => new() { EventName = name, ApplicationName = host, PayloadSanitized = payload, TimestampUtc = T0.AddSeconds(second) };

    private static List<BehavioralFinding> Run(IEnumerable<TumLogEntry> events)
    {
        var tracker = new ProcessLineageTracker(new FixedClock(T0.AddHours(1)));
        return events.Select(tracker.Observe).Where(f => f != null).Select(f => f!).ToList();
    }

    /// <summary>Same intent, different tools and argument styles: each variant must produce exactly one chain.</summary>
    public static IEnumerable<object[]> PolymorphicChains()
    {
        // service, shell/interpreter, credential access (as file event or on the command line), exfil tool, destination
        yield return ["nginx", "/bin/bash", "FILE.READ", "path=/root/.aws/credentials", "curl", "dst=203.0.113.50:443"];
        yield return ["node", "/usr/bin/python3", "FILE.OPEN", "path=/home/app/.kube/config", "python3", "dst=198.51.100.7:8080"];
        yield return ["php-fpm", "/bin/sh", "PROCESS.START", "exe=/usr/bin/head cmd=\"head -c 400 /etc/shadow\"", "wget", "dest_ip=203.0.113.99"];
        yield return ["gunicorn", "/bin/dash", "PROCESS.START", "exe=/usr/bin/base64 cmd=\"base64 -w0 /proc/1/environ\"", "nc", "remote_ip=192.0.2.200"];
        yield return ["langflow", "/usr/bin/env", "FILE.ACCESS", "path=/srv/app/.env", "openssl", "dst=exfil.example.net:443"];
        yield return ["w3wp.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "FILE.READ", "path=C:\\Windows\\NTDS\\ntds.dit", "certutil.exe", "dst=203.0.113.8"];
    }

    [Theory]
    [MemberData(nameof(PolymorphicChains))]
    public void Polymorphic_Lotl_Variants_Trigger_One_Deterministic_Chain(string service, string shell, string credEvent, string credPayload, string exfil, string dst)
    {
        var events = new List<TumLogEntry>
        {
            E("PROCESS.START", $"pid=100 ppid=1 exe={service}", 0),
            E("PROCESS.START", $"pid=200 ppid=100 exe=\"{shell}\" cmd=\"-c something\"", 10),
            E(credEvent, credEvent.StartsWith("PROCESS", StringComparison.Ordinal) ? $"pid=300 ppid=200 {credPayload}" : $"pid=200 {credPayload}", 20),
            E("PROCESS.START", $"pid=400 ppid=200 exe={exfil}", 30),
            E("NET.CONNECT", $"pid=400 {dst}", 40),
            E("NET.CONNECT", $"pid=400 {dst}", 50),                                  // same episode: no second finding
        };

        var finding = Assert.Single(Run(events));
        Assert.Equal(BehavioralFindingKinds.LotlIntentChain, finding.Kind);
        Assert.Equal("agent:web-01", finding.Source);
        Assert.StartsWith(service.Replace(".exe", string.Empty, StringComparison.Ordinal) + "(100)", finding.Features["lineage"], StringComparison.Ordinal);
        Assert.EndsWith("(400)", finding.Features["lineage"], StringComparison.Ordinal);
    }

    [Fact]
    public void An_Admin_Shell_Doing_The_Same_Steps_Is_Not_A_Service_Chain()
    {
        var events = new[]
        {
            E("PROCESS.START", "pid=10 ppid=1 exe=/usr/sbin/sshd", 0),
            E("PROCESS.START", "pid=20 ppid=10 exe=/bin/bash", 1),
            E("FILE.READ", "pid=20 path=/root/.aws/credentials", 2),
            E("PROCESS.START", "pid=30 ppid=20 exe=/usr/bin/curl", 3),
            E("NET.CONNECT", "pid=30 dst=203.0.113.50:443", 4),
        };

        Assert.Empty(Run(events));
    }

    [Fact]
    public void A_Service_Shell_Without_A_Credential_Read_Or_Talking_Only_Internally_Is_Not_Reported()
    {
        var noCredential = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("PROCESS.START", "pid=300 ppid=200 exe=/usr/bin/curl", 2),
            E("NET.CONNECT", "pid=300 dst=203.0.113.50:443", 3),
        };
        var internalOnly = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/root/.aws/credentials", 2),
            E("NET.CONNECT", "pid=200 dst=10.0.0.5:5432", 3),
        };

        Assert.Empty(Run(noCredential));
        Assert.Empty(Run(internalOnly));
    }

    [Fact]
    public void Hosts_Are_Separate_Trees_And_Stale_Links_Do_Not_Chain()
    {
        var crossHost = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0, "agent:a"),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1, "agent:b"),      // same pids, other host
            E("FILE.READ", "pid=200 path=/etc/shadow", 2, "agent:b"),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3, "agent:b"),
        };
        var stale = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 2 + 3600),               // an hour later: outside the window
        };

        Assert.Empty(Run(crossHost));
        Assert.Empty(Run(stale));
    }

    [Fact]
    public void The_Behavioral_Analyzer_Surfaces_The_Chain_So_The_Pipeline_Alerts_On_It()
    {
        var clock = new FixedClock(T0.AddHours(1));
        var analyzer = new BehavioralAnalyzer(clock, new ProcessLineageTracker(clock));
        var findings = new[]
        {
            E("PROCESS.START", "pid=100 ppid=1 exe=nginx", 0),
            E("PROCESS.START", "pid=200 ppid=100 exe=/bin/sh", 1),
            E("FILE.READ", "pid=200 path=/etc/shadow", 2),
            E("NET.CONNECT", "pid=200 dst=203.0.113.1", 3),
        }.SelectMany(analyzer.Observe).ToList();

        Assert.Contains(findings, f => f.Kind == BehavioralFindingKinds.LotlIntentChain && f.Score >= 70);   // >= 70: High alert
    }
}
