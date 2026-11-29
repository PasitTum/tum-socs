// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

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
