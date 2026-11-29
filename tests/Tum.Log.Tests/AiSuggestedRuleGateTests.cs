// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Infrastructure.Detection;
using Tum.Trust.Security.Infrastructure.Sigma;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>AI-suggested Sigma rules pass a stricter gate than hand-written ones before they go live.</summary>
    public class AiSuggestedRuleGateTests : IDisposable
    {
        private readonly string _dir = Path.Combine(Path.GetTempPath(), "ai_rule_gate_" + Guid.NewGuid().ToString("N"));
        private readonly SigmaRuleEngine _engine = new();
        private readonly SigmaRuleLoaderService _loader;

        public AiSuggestedRuleGateTests()
        {
            Directory.CreateDirectory(_dir);
            // The shipped corpus, copied into this test's rules directory.
            string rulesDir = Path.Combine(_dir, "rules");
            Directory.CreateDirectory(Path.Combine(rulesDir, "baseline"));
            File.Copy(FindRepoFile(Path.Combine("rules", "baseline", "benign_events.json")), Path.Combine(rulesDir, "baseline", "benign_events.json"));
            _loader = new SigmaRuleLoaderService(
                _engine,
                Options.Create(new SiemServerOptions { StorageDirectory = _dir, RulesDirectory = rulesDir }),
                NullLogger<SigmaRuleLoaderService>.Instance);
        }

        private static string FindRepoFile(string relative)
        {
            for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
            {
                string candidate = Path.Combine(dir.FullName, relative);
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            throw new FileNotFoundException(relative);
        }

        [Fact]
        public void Without_The_Baseline_Corpus_AI_Rules_Are_Refused()
        {
            var loader = new SigmaRuleLoaderService(
                new SigmaRuleEngine(),
                Options.Create(new SiemServerOptions { StorageDirectory = _dir, RulesDirectory = Path.Combine(_dir, "empty-rules") }),
                NullLogger<SigmaRuleLoaderService>.Instance);
            Directory.CreateDirectory(Path.Combine(_dir, "empty-rules"));

            var ex = Assert.Throws<InvalidOperationException>(() => loader.RegisterAiSuggestedFromYaml(Rule("ai-nocorpus", "  selection:\n    PayloadSanitized|contains: 'UNION SELECT'")));
            Assert.Contains("baseline corpus", ex.Message, StringComparison.Ordinal);
        }

        public void Dispose()
        {
            try { Directory.Delete(_dir, true); } catch { }
        }

        private static string Rule(string id, string detection) => $@"
title: AI Suggested {id}
id: {id}
status: experimental
level: high
logsource:
  category: webserver
  product: tumlog
detection:
{detection}
  condition: selection
";

        [Fact]
        public void A_Specific_Rule_Is_Registered_Tagged_And_Persisted_With_Its_Provenance()
        {
            var rule = _loader.RegisterAiSuggestedFromYaml(Rule("ai-ok-001", "  selection:\n    PayloadSanitized|contains: 'UNION SELECT'"));

            Assert.Contains(SigmaRuleLoaderService.AiSuggestedTag, rule.Tags);
            Assert.Contains(_engine.GetRules(), r => r.Id == "ai-ok-001");
            string persisted = File.ReadAllText(Directory.GetFiles(Path.Combine(_dir, "custom_rules"), "*ai-ok-001*").Single());
            Assert.Contains(SigmaRuleLoaderService.AiSuggestedTag, persisted);
        }

        [Theory]
        [InlineData("  selection:\n    PayloadSanitized|contains: '*'")]
        [InlineData("  selection:\n    EventName: '*'\n    ClientIp: '**'")]
        public void Wildcard_Only_Selections_Are_Rejected(string detection)
        {
            var ex = Assert.Throws<InvalidOperationException>(() => _loader.RegisterAiSuggestedFromYaml(Rule("ai-wild", detection)));
            Assert.Contains("wildcard", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(_engine.GetRules(), r => r.Id == "ai-wild");
        }

        [Fact]
        public void A_Rule_That_Fires_On_Benign_Baseline_Traffic_Is_Rejected_By_The_Dry_Run()
        {
            var ex = Assert.Throws<InvalidOperationException>(() =>
                _loader.RegisterAiSuggestedFromYaml(Rule("ai-broad", "  selection:\n    EventName|startswith: 'HTTP'")));

            Assert.Contains("dry-run", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(_engine.GetRules(), r => r.Id == "ai-broad");
        }

        [Fact]
        public void The_Same_Broad_Rule_Is_Still_Accepted_Through_The_Manual_Path()
        {
            // The gate applies to AI output only; hand-written rules keep the existing behaviour.
            var rule = _loader.RegisterFromYaml(Rule("manual-broad", "  selection:\n    EventName|startswith: 'HTTP'"));
            Assert.DoesNotContain(SigmaRuleLoaderService.AiSuggestedTag, rule.Tags);
        }
    }
}
