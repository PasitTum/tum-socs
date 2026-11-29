// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>Correlation windows survive a restart: the engine replays the sealed ledger tail on start-up.</summary>
public sealed class SigmaCorrelationWarmupTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "corr_warmup_" + Guid.NewGuid().ToString("N"));

    public SigmaCorrelationWarmupTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private static SigmaRuleEngine NewEngine()
    {
        var engine = new SigmaRuleEngine();
        engine.RegisterRule(new SigmaRule
        {
            Id = "auth-fail",
            Title = "Auth failure",
            Selections = { ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { ["EventName"] = new() { "AUTH.FAILED" } } },
            Condition = "selection"
        });
        engine.RegisterRule(new SigmaRule
        {
            Id = "burst",
            Title = "Burst",
            Correlation = new SigmaCorrelation
            {
                Type = SigmaCorrelationType.EventCount,
                Rules = { "auth-fail" },
                GroupBy = { "ClientIp" },
                Timespan = TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = 3 },
                Generate = true
            }
        });
        return engine;
    }

    private static TumLogEntry Fail(DateTimeOffset at) => new()
    {
        LogId = Guid.NewGuid().ToString("N"), EventName = "AUTH.FAILED", ClientIp = "198.51.100.7", TimestampUtc = at
    };

    private static bool Fires(SigmaRuleEngine engine, TumLogEntry entry) => engine.Evaluate(entry).Any(m => m.IsCorrelation);

    /// <summary>Two failures are sealed, then the server restarts; the third failure must still complete the burst.</summary>
    private async Task<DateTimeOffset> SealTwoFailuresBeforeRestart(DateTimeOffset now)
    {
        var chain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        var engine = NewEngine();
        foreach (var at in new[] { now.AddMinutes(-2), now.AddMinutes(-1) })
        {
            var entry = Fail(at);
            Assert.False(Fires(engine, entry));
            await chain.AppendEntryAsync(entry);
        }

        return now;
    }

    [Fact]
    public async Task Restart_In_The_Middle_Of_A_Burst_Still_Fires_On_The_Expected_Event()
    {
        var now = await SealTwoFailuresBeforeRestart(DateTimeOffset.UtcNow);

        var restartedChain = new TamperProofLogChain(new TumLogOptions { StorageDirectory = _dir });
        var restartedEngine = NewEngine();
        int replayed = restartedEngine.WarmUpCorrelations(await restartedChain.GetRecentEntriesAsync(int.MaxValue), now);

        Assert.Equal(2, replayed);
        Assert.True(Fires(restartedEngine, Fail(now)));
    }

    [Fact]
    public async Task Without_Warmup_The_Restart_Would_Lose_The_Burst()
    {
        var now = await SealTwoFailuresBeforeRestart(DateTimeOffset.UtcNow);

        Assert.False(Fires(NewEngine(), Fail(now)));
    }

    [Fact]
    public void Entries_Older_Than_The_Longest_Timespan_Are_Not_Replayed()
    {
        var now = DateTimeOffset.UtcNow;
        var engine = NewEngine();

        int replayed = engine.WarmUpCorrelations(new[] { Fail(now.AddMinutes(-30)), Fail(now.AddMinutes(-20)), Fail(now.AddMinutes(-1)) }, now);

        Assert.Equal(1, replayed);
        Assert.False(Fires(engine, Fail(now)));   // only one in-window failure was restored, plus this one
    }

    [Fact]
    public void Engine_Without_Correlations_Replays_Nothing()
    {
        var engine = new SigmaRuleEngine();
        Assert.Equal(0, engine.WarmUpCorrelations(new[] { Fail(DateTimeOffset.UtcNow) }, DateTimeOffset.UtcNow));
    }
}
