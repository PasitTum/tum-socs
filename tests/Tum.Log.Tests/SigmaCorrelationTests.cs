// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class SigmaCorrelationParserTests
    {
        private const string FullYaml = @"
title: Spraying
id: corr-001
name: spraying_by_ip
level: high
tags:
    - attack.t1110.003
correlation:
    type: value_count
    rules:
        - base-auth-fail   # referenced by id
        - auth_fail_named
    group-by:
        - ClientIp
    field: UserId
    timespan: 10m
    condition:
        gte: 5
        lt: 1000
    generate: true
";

        [Fact]
        public void Yaml_Block_Parses_Every_Field_And_Strips_Inline_Comments()
        {
            var rule = SigmaRuleParser.ParseYaml(FullYaml);

            Assert.Equal("spraying_by_ip", rule.Name);
            var c = Assert.IsType<SigmaCorrelation>(rule.Correlation);
            Assert.Equal(SigmaCorrelationType.ValueCount, c.Type);
            Assert.Equal(new[] { "base-auth-fail", "auth_fail_named" }, c.Rules);
            Assert.Equal(new[] { "ClientIp" }, c.GroupBy);
            Assert.Equal("UserId", c.Field);
            Assert.Equal(TimeSpan.FromMinutes(10), c.Timespan);
            Assert.Equal(5, c.Condition.Gte);
            Assert.Equal(1000, c.Condition.Lt);
            Assert.True(c.Generate);
            Assert.Null(SigmaCorrelationParser.Validate(c));
            Assert.Empty(rule.Selections);
        }

        [Fact]
        public void Inline_Flow_Forms_And_Defaults_Are_Supported()
        {
            var rule = SigmaRuleParser.ParseYaml(@"
title: Burst
id: corr-002
correlation:
    type: event_count
    rules: [a, 'b']
    group-by: ClientIp
    timespan: 30s
    condition: { gte: 3 }
");
            var c = rule.Correlation!;
            Assert.Equal(new[] { "a", "b" }, c.Rules);
            Assert.Equal(new[] { "ClientIp" }, c.GroupBy);
            Assert.Equal(TimeSpan.FromSeconds(30), c.Timespan);
            Assert.Equal(3, c.Condition.Gte);
            Assert.False(c.Generate); // Sigma default
        }

        [Fact]
        public void Json_Correlation_Parses()
        {
            var rule = SigmaRuleParser.ParseJson(@"{
              ""title"": ""Burst"", ""id"": ""corr-json"",
              ""correlation"": { ""type"": ""event_count"", ""rules"": [""x""], ""group-by"": [""UserId""],
                                ""timespan"": ""1h"", ""condition"": { ""gt"": 9 }, ""generate"": true } }").Single();

            var c = rule.Correlation!;
            Assert.Equal(new[] { "x" }, c.Rules);
            Assert.Equal(new[] { "UserId" }, c.GroupBy);
            Assert.Equal(TimeSpan.FromHours(1), c.Timespan);
            Assert.Equal(9, c.Condition.Gt);
            Assert.True(c.Generate);
        }

        [Theory]
        [InlineData("temporal")]
        [InlineData("temporal_ordered")]
        [InlineData("bogus")]
        public void Unsupported_Types_Are_Rejected_Explicitly(string type)
            => Assert.Throws<ArgumentException>(() => SigmaRuleParser.ParseYaml($"title: t\ncorrelation:\n  type: {type}\n"));

        [Theory]
        [InlineData("5")]
        [InlineData("5x")]
        [InlineData("0m")]
        [InlineData("-1h")]
        public void Invalid_Timespans_Are_Rejected(string value)
            => Assert.Throws<ArgumentException>(() => SigmaCorrelationParser.ParseTimespan(value));

        [Fact]
        public void Validation_Explains_Unusable_Correlations()
        {
            static string? Problem(Action<SigmaCorrelation> edit)
            {
                var c = new SigmaCorrelation
                {
                    Rules = { "r" },
                    Timespan = TimeSpan.FromMinutes(5),
                    Condition = new SigmaCorrelationCondition { Gte = 3 }
                };
                edit(c);
                return SigmaCorrelationParser.Validate(c);
            }

            Assert.Null(Problem(_ => { }));
            Assert.Contains("rules", Problem(c => c.Rules.Clear()));
            Assert.Contains("timespan", Problem(c => c.Timespan = TimeSpan.Zero));
            Assert.Contains("absence", Problem(c => c.Condition = new SigmaCorrelationCondition { Lt = 3 }));
            Assert.Contains("group-by", Problem(c => c.GroupBy.Add("NoSuchField")));
            Assert.Contains("field", Problem(c => c.Type = SigmaCorrelationType.ValueCount));
            Assert.Contains("NoSuchField", Problem(c => { c.Type = SigmaCorrelationType.ValueCount; c.Field = "NoSuchField"; }));
        }

        [Fact]
        public void Hash_Inside_Quotes_Or_Words_Is_Not_A_Comment()
        {
            var rule = SigmaRuleParser.ParseYaml(@"
title: Quoted hash
id: q-001
detection:
    selection:
        PayloadSanitized|contains:
            - 'issue #42'
            - C#compiler
            - plain # trailing comment
    condition: selection
");
            Assert.Equal(new[] { "issue #42", "C#compiler", "plain" }, rule.Selections["selection"]["PayloadSanitized|contains"]);
        }
    }

    public class SigmaCorrelationEngineTests
    {
        private static readonly DateTimeOffset T0 = new(2026, 11, 29, 8, 0, 0, TimeSpan.Zero);

        private static SigmaRule BaseRule(string id = "base-auth-fail", string? name = null) => new()
        {
            Id = id,
            Name = name,
            Title = "Auth failure",
            Selections =
            {
                ["selection"] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)
                {
                    ["EventName"] = new() { "AUTH.FAILED" }
                }
            },
            Condition = "selection"
        };

        private static SigmaRule Correlation(
            string reference = "base-auth-fail",
            SigmaCorrelationType type = SigmaCorrelationType.EventCount,
            long gte = 3,
            bool generate = true,
            string? field = null,
            TimeSpan? timespan = null) => new()
        {
            Id = "corr",
            Title = "Burst",
            Level = SigmaRuleLevel.High,
            Tags = { "attack.t1110.001" },
            Correlation = new SigmaCorrelation
            {
                Type = type,
                Rules = { reference },
                GroupBy = { "ClientIp" },
                Field = field,
                Timespan = timespan ?? TimeSpan.FromMinutes(5),
                Condition = new SigmaCorrelationCondition { Gte = gte },
                Generate = generate
            }
        };

        private static TumLogEntry Fail(string ip, int secondsAfterStart, string user = "alice") => new()
        {
            LogId = Guid.NewGuid().ToString("N"),
            EventName = "AUTH.FAILED",
            ClientIp = ip,
            UserId = user,
            TimestampUtc = T0.AddSeconds(secondsAfterStart)
        };

        private static SigmaRuleEngine Engine(params SigmaRule[] rules)
        {
            var engine = new SigmaRuleEngine();
            engine.RegisterRules(rules);
            return engine;
        }

        private static List<SigmaMatchResult> Correlations(IReadOnlyList<SigmaMatchResult> matches)
            => matches.Where(m => m.IsCorrelation).ToList();

        [Fact]
        public void Event_Count_Fires_On_The_Threshold_Event_Per_Group_And_Comes_First()
        {
            var engine = Engine(BaseRule(), Correlation());

            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 0))));
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.2", 1))));   // other group
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 2))));

            var third = Fail("10.0.0.1", 3);
            var matches = engine.Evaluate(third);

            var correlation = matches[0];
            Assert.True(correlation.IsCorrelation);
            Assert.Equal("corr", correlation.RuleId);
            Assert.Equal("ClientIp=10.0.0.1", correlation.GroupKey);
            Assert.Equal(3, correlation.CorrelatedValue);
            Assert.Equal(third.LogId, correlation.LogId);
            Assert.Equal(new[] { "T1110.001" }, correlation.MitreTechniques);
            Assert.Contains(matches, m => m.RuleId == "base-auth-fail"); // generate: true keeps the base match
        }

        [Fact]
        public void Events_Outside_The_Timespan_Do_Not_Count()
        {
            var engine = Engine(BaseRule(), Correlation(timespan: TimeSpan.FromMinutes(1)));

            engine.Evaluate(Fail("10.0.0.1", 0));
            engine.Evaluate(Fail("10.0.0.1", 30));
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 120)))); // first two expired

            engine.Evaluate(Fail("10.0.0.1", 150));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 170))));
        }

        [Fact]
        public void Window_Restarts_After_Firing_So_A_Burst_Alerts_Once_Per_Threshold()
        {
            var engine = Engine(BaseRule(), Correlation());

            var fired = Enumerable.Range(0, 7)
                .Select(i => Correlations(engine.Evaluate(Fail("10.0.0.1", i))).Count)
                .ToList();

            Assert.Equal(new[] { 0, 0, 1, 0, 0, 1, 0 }, fired);
        }

        [Fact]
        public void Value_Count_Counts_Distinct_Values_Not_Events()
        {
            var engine = Engine(BaseRule(), Correlation(type: SigmaCorrelationType.ValueCount, field: "UserId"));

            for (int i = 0; i < 5; i++)
            {
                Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", i, user: "alice"))));
            }

            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 6, user: "bob"))));
            var spray = Correlations(engine.Evaluate(Fail("10.0.0.1", 7, user: "carol")));
            Assert.Equal(3, Assert.Single(spray).CorrelatedValue);
        }

        [Fact]
        public void Generate_False_Hides_Base_Matches_But_Still_Correlates()
        {
            var engine = Engine(BaseRule(), Correlation(generate: false));

            Assert.Empty(engine.Evaluate(Fail("10.0.0.1", 0)));
            Assert.Empty(engine.Evaluate(Fail("10.0.0.1", 1)));
            var third = engine.Evaluate(Fail("10.0.0.1", 2));

            var only = Assert.Single(third);
            Assert.True(only.IsCorrelation);
        }

        [Fact]
        public void Rules_Can_Be_Referenced_By_Name()
        {
            var engine = Engine(BaseRule(id: "uuid-123", name: "auth_fail"), Correlation(reference: "auth_fail", gte: 2));

            engine.Evaluate(Fail("10.0.0.1", 0));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 1))));
        }

        [Fact]
        public void Correlation_Rules_Are_Listed_Toggled_And_Removed_Like_Other_Rules()
        {
            var engine = Engine(BaseRule(), Correlation(gte: 1));

            Assert.Equal(2, engine.ActiveRuleCount);
            Assert.Contains(engine.GetRules(), r => r.Id == "corr" && r.Correlation != null);

            Assert.True(engine.SetRuleEnabled("corr", false));
            Assert.Equal(1, engine.ActiveRuleCount);
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 0))));

            Assert.True(engine.SetRuleEnabled("corr", true));
            Assert.Single(Correlations(engine.Evaluate(Fail("10.0.0.1", 1))));

            Assert.True(engine.RemoveRule("corr"));
            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "corr");
            Assert.Empty(Correlations(engine.Evaluate(Fail("10.0.0.1", 2))));
        }

        [Fact]
        public void Invalid_Correlation_Is_Not_Registered()
        {
            var bad = Correlation();
            bad.Correlation!.Condition = new SigmaCorrelationCondition { Lte = 3 }; // no lower bound

            var engine = Engine(BaseRule(), bad);

            Assert.DoesNotContain(engine.GetRules(), r => r.Id == "corr");
            Assert.Equal(1, engine.ActiveRuleCount);
        }

        [Fact]
        public void Events_That_Match_No_Referenced_Rule_Are_Ignored()
        {
            var engine = Engine(BaseRule(), Correlation(gte: 1));
            var unrelated = new TumLogEntry { EventName = "AUTH.LOGIN", ClientIp = "10.0.0.1", TimestampUtc = T0 };

            Assert.Empty(engine.Evaluate(unrelated));
        }
    }

    public class SigmaCorrelationLoaderTests : IDisposable
    {
        private readonly string _root = Path.Combine(Path.GetTempPath(), "sigma_corr_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_root))
            {
                try { Directory.Delete(_root, true); } catch { }
            }
        }

        private (SigmaRuleEngine Engine, SigmaRuleLoaderService Loader) Create()
        {
            string rules = Path.Combine(_root, "rules");
            Directory.CreateDirectory(rules);
            var options = Options.Create(new SiemServerOptions { StorageDirectory = Path.Combine(_root, "storage"), RulesDirectory = rules });
            var engine = new SigmaRuleEngine();
            return (engine, new SigmaRuleLoaderService(engine, options, NullLogger<SigmaRuleLoaderService>.Instance));
        }

        private const string CustomCorrelation = @"
title: Custom Burst
id: custom-corr-001
name: custom_burst
level: high
correlation:
    type: value_count
    rules:
        - some-base-rule
    group-by:
        - ClientIp
        - Environment
    field: UserId
    timespan: 90m
    condition:
        gte: 4
        lte: 50
    generate: true
";

        [Fact]
        public void Custom_Correlation_Rule_Is_Accepted_Persisted_And_Survives_Restart()
        {
            var (engine, loader) = Create();
            var created = loader.RegisterFromYaml(CustomCorrelation);
            Assert.NotNull(created.Correlation);
            Assert.Contains(engine.GetRules(), r => r.Id == "custom-corr-001");

            // Fresh engine + loader reads the persisted custom rule back.
            var (engine2, loader2) = Create();
            loader2.LoadAllRules();
            var reloaded = engine2.GetRules().Single(r => r.Id == "custom-corr-001");

            Assert.Equal("custom_burst", reloaded.Name);
            var c = reloaded.Correlation!;
            Assert.Equal(SigmaCorrelationType.ValueCount, c.Type);
            Assert.Equal(new[] { "some-base-rule" }, c.Rules);
            Assert.Equal(new[] { "ClientIp", "Environment" }, c.GroupBy);
            Assert.Equal("UserId", c.Field);
            Assert.Equal(TimeSpan.FromMinutes(90), c.Timespan);
            Assert.Equal(4, c.Condition.Gte);
            Assert.Equal(50, c.Condition.Lte);
            Assert.True(c.Generate);
        }

        [Fact]
        public void Invalid_Custom_Correlation_Is_Rejected_With_The_Reason()
        {
            var (_, loader) = Create();
            string invalid = CustomCorrelation.Replace("        gte: 4\n", string.Empty).Replace("        gte: 4\r\n", string.Empty);

            var ex = Assert.Throws<InvalidOperationException>(() => loader.RegisterFromYaml(invalid));
            Assert.Contains("absence", ex.Message);
        }
    }
}
