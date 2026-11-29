// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Sigma v2 temporal / temporal_ordered correlations: every referenced rule within the timespan, per group.</summary>
public class SigmaTemporalCorrelationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);

    private static SigmaRule Detection(string id, string eventName) => new()
    {
        Id = id,
        Title = id,
        Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { eventName } } },
        Condition = "selection"
    };

    private static SigmaRule Temporal(SigmaCorrelationType type, params string[] rules) => new()
    {
        Id = "temporal",
        Title = "Recon then exploit",
        Correlation = new SigmaCorrelation
        {
            Type = type,
            Rules = rules.ToList(),
            GroupBy = { "ClientIp" },
            Timespan = TimeSpan.FromMinutes(10),
            Generate = true
        }
    };

    private static SigmaRuleEngine Engine(SigmaCorrelationType type)
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(Detection("scan", "NET.PORTSCAN"));
        engine.RegisterRule(Detection("login", "AUTH.FAILED"));
        engine.RegisterRule(Detection("exec", "PROC.SHELL"));
        engine.RegisterRule(Temporal(type, "scan", "login", "exec"));
        return engine;
    }

    private static bool Fires(SigmaRuleEngine engine, string eventName, int minute, string ip = "198.51.100.7")
        => engine.Evaluate(new TumLogEntry
        {
            LogId = Guid.NewGuid().ToString("N"),
            EventName = eventName,
            ClientIp = ip,
            TimestampUtc = T0.AddMinutes(minute)
        }).Any(m => m.IsCorrelation && m.RuleId == "temporal");

    [Fact]
    public void Temporal_Fires_When_All_Rules_Occur_In_Any_Order_Within_The_Timespan()
    {
        var engine = Engine(SigmaCorrelationType.Temporal);

        Assert.False(Fires(engine, "PROC.SHELL", 0));
        Assert.False(Fires(engine, "NET.PORTSCAN", 2));
        Assert.False(Fires(engine, "NET.PORTSCAN", 3, ip: "203.0.113.1"));   // other group
        Assert.True(Fires(engine, "AUTH.FAILED", 4));
        Assert.False(Fires(engine, "AUTH.FAILED", 5));                       // restarted after firing
    }

    [Fact]
    public void Temporal_Does_Not_Fire_When_Steps_Are_Further_Apart_Than_The_Timespan()
    {
        var engine = Engine(SigmaCorrelationType.Temporal);

        Assert.False(Fires(engine, "NET.PORTSCAN", 0));
        Assert.False(Fires(engine, "AUTH.FAILED", 5));
        Assert.False(Fires(engine, "PROC.SHELL", 12));   // the scan at 0 expired
        Assert.True(Fires(engine, "NET.PORTSCAN", 13));  // a fresh scan completes the set again
    }

    [Fact]
    public void Temporal_Ordered_Requires_The_Referenced_Order()
    {
        var engine = Engine(SigmaCorrelationType.TemporalOrdered);

        Assert.False(Fires(engine, "AUTH.FAILED", 0));   // out of order: ignored
        Assert.False(Fires(engine, "PROC.SHELL", 1));
        Assert.False(Fires(engine, "NET.PORTSCAN", 2));
        Assert.False(Fires(engine, "PROC.SHELL", 3));    // skips "login"
        Assert.False(Fires(engine, "AUTH.FAILED", 4));
        Assert.True(Fires(engine, "PROC.SHELL", 5));
    }

    [Fact]
    public void Temporal_Ordered_Must_Complete_Within_The_Timespan_Of_The_First_Step()
    {
        var engine = Engine(SigmaCorrelationType.TemporalOrdered);

        Assert.False(Fires(engine, "NET.PORTSCAN", 0));
        Assert.False(Fires(engine, "AUTH.FAILED", 6));
        Assert.False(Fires(engine, "PROC.SHELL", 11));   // 11 min after the first step
        Assert.False(Fires(engine, "NET.PORTSCAN", 12)); // restart
        Assert.False(Fires(engine, "AUTH.FAILED", 13));
        Assert.True(Fires(engine, "PROC.SHELL", 14));
    }

    private static SigmaRule Detection(string id, params string[] eventNames) => new()
    {
        Id = id,
        Title = id,
        Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = eventNames.ToList() } },
        Condition = "selection"
    };

    [Fact]
    public void Temporal_Ordered_Rejects_A_Next_Step_Earlier_Than_The_Previous_One()
    {
        var engine = Engine(SigmaCorrelationType.TemporalOrdered);

        Assert.False(Fires(engine, "NET.PORTSCAN", 60));
        Assert.False(Fires(engine, "AUTH.FAILED", 0));    // an hour *before* the scan: not "after" it
        Assert.False(Fires(engine, "PROC.SHELL", 61));
        Assert.False(Fires(engine, "AUTH.FAILED", 62));
        Assert.True(Fires(engine, "PROC.SHELL", 63));     // in order and in window still completes
    }

    [Fact]
    public void Temporal_Ordered_Expires_Prefixes_Against_The_Groups_Newest_Event()
    {
        var engine = Engine(SigmaCorrelationType.TemporalOrdered);

        Assert.False(Fires(engine, "NET.PORTSCAN", 0));
        Assert.False(Fires(engine, "AUTH.FAILED", 1));
        Assert.False(Fires(engine, "AUTH.FAILED", 20));   // newest is now 20: the window is [10, 20]
        Assert.False(Fires(engine, "PROC.SHELL", 2));     // A@0 and C@2 are both outside it
    }

    [Fact]
    public void Temporal_Ordered_An_Event_Matching_First_And_Next_Step_Also_Starts_A_New_Sequence()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(Detection("first", "X", "Y"));
        engine.RegisterRule(Detection("second", "Y", "Z"));
        engine.RegisterRule(Detection("third", "W"));
        engine.RegisterRule(Temporal(SigmaCorrelationType.TemporalOrdered, "first", "second", "third"));

        Assert.False(Fires(engine, "X", 0));
        Assert.False(Fires(engine, "Y", 9));    // second step of the 0-minute prefix *and* a new first step
        Assert.False(Fires(engine, "Z", 10));
        Assert.True(Fires(engine, "W", 11));    // the 0-minute prefix expired; the 9-minute one completes
    }

    [Theory]
    [InlineData("NET.PORTSCAN:0", "AUTH.FAILED:2", "AUTH.FAILED:8", "PROC.SHELL:5")]    // a later B must not hide B@2
    [InlineData("NET.PORTSCAN:0", "NET.PORTSCAN:8", "AUTH.FAILED:5", "PROC.SHELL:6")]   // a later A must not hide A@0
    public void Temporal_Ordered_Fires_For_Any_In_Order_Subsequence_Despite_Out_Of_Order_Arrival(params string[] events)
    {
        var engine = Engine(SigmaCorrelationType.TemporalOrdered);
        bool fired = false;
        foreach (string e in events)
        {
            var parts = e.Split(':');
            fired |= Fires(engine, parts[0], int.Parse(parts[1]));
        }

        Assert.True(fired);
    }

    [Fact]
    public void Temporal_Duplicate_Alias_Is_Caught_When_The_Detection_Registers_After_The_Correlation()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(Temporal(SigmaCorrelationType.Temporal, "uuid-123", "port_scan"));   // both unresolved yet
        var scan = Detection("uuid-123", "NET.PORTSCAN");
        scan.Name = "port_scan";
        engine.RegisterRule(scan);

        Assert.False(Fires(engine, "NET.PORTSCAN", 0));
        Assert.False(Fires(engine, "NET.PORTSCAN", 1));
    }

    [Fact]
    public void Invalid_Non_Generating_Correlation_Does_Not_Suppress_Its_Base_Detection()
    {
        var engine = new SigmaRuleEngine();
        var correlation = Temporal(SigmaCorrelationType.Temporal, "uuid-123", "port_scan");
        correlation.Correlation!.Generate = false;
        engine.RegisterRule(correlation);
        var scan = Detection("uuid-123", "NET.PORTSCAN");
        scan.Name = "port_scan";
        engine.RegisterRule(scan);

        var matches = engine.Evaluate(new TumLogEntry { LogId = "x", EventName = "NET.PORTSCAN", ClientIp = "198.51.100.7", TimestampUtc = T0 });

        Assert.Contains(matches, m => m.RuleId == "uuid-123");   // the base alert still reaches the caller
    }

    [Fact]
    public void Temporal_Rejects_An_Id_And_A_Name_Of_The_Same_Detection()
    {
        var engine = new SigmaRuleEngine();
        var scan = Detection("uuid-123", "NET.PORTSCAN");
        scan.Name = "port_scan";
        engine.RegisterRule(scan);
        engine.RegisterRule(Temporal(SigmaCorrelationType.Temporal, "uuid-123", "port_scan"));

        Assert.False(Fires(engine, "NET.PORTSCAN", 0));   // one event must not satisfy both references
        Assert.Equal(1, engine.ActiveRuleCount);
    }

    [Fact]
    public void Temporal_Types_Parse_And_Validate()
    {
        var rule = SigmaRuleParser.ParseYaml("""
            title: Recon then exploit
            id: t1
            correlation:
              type: temporal_ordered
              rules:
                - scan
                - login
              group-by:
                - ClientIp
              timespan: 10m
            """);

        Assert.Equal(SigmaCorrelationType.TemporalOrdered, rule.Correlation!.Type);
        Assert.Null(SigmaCorrelationParser.Validate(rule.Correlation));

        Assert.Contains("at least two", SigmaCorrelationParser.Validate(new SigmaCorrelation
        {
            Type = SigmaCorrelationType.Temporal, Rules = { "only-one" }, Timespan = TimeSpan.FromMinutes(1)
        }));
    }
}
