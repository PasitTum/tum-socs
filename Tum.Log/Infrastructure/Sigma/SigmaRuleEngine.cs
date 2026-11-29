// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Native Sigma Rule Engine compiling open SigmaHQ rules into in-memory Expression Trees.
    /// Evaluates incoming log streams with zero reflection during runtime for ultra-low latency.
    /// </summary>
    public class SigmaRuleEngine : ISigmaRuleEngine
    {
        private class CompiledSigmaRule
        {
            public SigmaRule Rule { get; set; } = null!;
            public Func<TumLogEntry, bool> Evaluator { get; set; } = null!;
        }

        private readonly List<CompiledSigmaRule> _rules = new();
        private readonly Dictionary<string, List<CompiledSigmaRule>> _indexedCategoryRules = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<CompiledSigmaRule> _universalRules = new();
        private readonly object _lock = new();
        private readonly ILogger<SigmaRuleEngine> _logger;
        private readonly SigmaCorrelationEngine _correlations = new();
        private volatile Dictionary<string, string> _aliasMap = new(StringComparer.OrdinalIgnoreCase);

        private static readonly MethodInfo StringContainsMethod = typeof(string).GetMethod(
            nameof(string.Contains),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringStartsWithMethod = typeof(string).GetMethod(
            nameof(string.StartsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEndsWithMethod = typeof(string).GetMethod(
            nameof(string.EndsWith),
            new[] { typeof(string), typeof(StringComparison) })!;

        private static readonly MethodInfo StringEqualsMethod = typeof(string).GetMethod(
            nameof(string.Equals),
            new[] { typeof(string), typeof(StringComparison) })!;

        /// <inheritdoc />
        public int ActiveRuleCount
        {
            get
            {
                lock (_lock)
                {
                    return _rules.Count(r => r.Rule.Enabled) + _correlations.Rules.Count(r => r.Enabled);
                }
            }
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaRule> GetRules()
        {
            lock (_lock)
            {
                return _rules.Select(r => r.Rule).Concat(_correlations.Rules).ToList().AsReadOnly();
            }
        }

        /// <inheritdoc />
        public bool RemoveRule(string ruleId)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                int removed = _rules.RemoveAll(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                var aliasMap = BuildAliasMapUnderLock();
                if (_correlations.Remove(trimmedId, aliasMap))
                {
                    removed++;
                }

                if (removed > 0)
                {
                    RebuildIndicesUnderLock();
                    _correlations.RefreshSuppression(aliasMap);
                    _logger.LogInformation("Removed Sigma rule '{RuleId}' (remaining active: {Count})", SanitizeForLog(trimmedId), _rules.Count(r => r.Rule.Enabled));
                    return true;
                }

                return false;
            }
        }

        /// <inheritdoc />
        public bool SetRuleEnabled(string ruleId, bool enabled)
        {
            if (string.IsNullOrWhiteSpace(ruleId))
            {
                return false;
            }

            string trimmedId = ruleId.Trim();
            lock (_lock)
            {
                var aliasMap = BuildAliasMapUnderLock();
                var correlation = _correlations.Rules.FirstOrDefault(r =>
                    string.Equals(r.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (correlation != null)
                {
                    correlation.Enabled = enabled;
                    _correlations.RefreshSuppression(aliasMap);
                    _logger.LogInformation("Set Sigma correlation rule '{RuleId}' enabled={Enabled}", SanitizeForLog(trimmedId), enabled);
                    return true;
                }

                var target = _rules.FirstOrDefault(r =>
                    string.Equals(r.Rule.Id, trimmedId, StringComparison.OrdinalIgnoreCase));
                if (target == null)
                {
                    return false;
                }

                target.Rule.Enabled = enabled;
                RebuildIndicesUnderLock();
                _logger.LogInformation(
                    "Set Sigma rule '{RuleId}' enabled={Enabled} (active: {ActiveCount}/{TotalCount})",
                    SanitizeForLog(trimmedId),
                    enabled,
                    _rules.Count(r => r.Rule.Enabled),
                    _rules.Count);
                return true;
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SigmaRuleEngine"/> class.
        /// </summary>
        /// <param name="logger">Optional logger instance.</param>
        public SigmaRuleEngine(ILogger<SigmaRuleEngine>? logger = null)
        {
            _logger = logger ?? NullLogger<SigmaRuleEngine>.Instance;
        }

        /// <inheritdoc />
        public void RegisterRule(SigmaRule rule)
        {
            if (rule == null) throw new ArgumentNullException(nameof(rule));

            if (rule.Correlation != null)
            {
                RegisterCorrelationRule(rule);
                return;
            }

            try
            {
                var evaluator = CompileEvasionResistant(rule);
                if (evaluator == null)
                {
                    lock (_lock)
                    {
                        _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                        RebuildIndicesUnderLock();
                        _correlations.RefreshSuppression(BuildAliasMapUnderLock());
                    }
                    _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}) because it contains unmapped fields or invalid condition.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                    return;
                }

                string? collidesWith;
                lock (_lock)
                {
                    collidesWith = FindIdentifierCollisionUnderLock(rule);
                    _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                    _rules.Add(new CompiledSigmaRule { Rule = rule, Evaluator = evaluator });
                    RebuildIndicesUnderLock();
                    var aliasMap = BuildAliasMapUnderLock();
                    _correlations.Remove(rule.Id, aliasMap);
                }

                if (collidesWith != null)
                {
                    _logger.LogWarning(
                        "Sigma rule '{Title}' ({Id}) has an id or name that collides with rule {OtherId}; the colliding name is not usable as a correlation reference (ids take precedence).",
                        SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(collidesWith));
                }

                _logger.LogInformation("Compiled and registered Sigma rule '{Title}' ({Id})", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to compile Sigma rule '{Title}' ({Id}): {Message}", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(ex.Message));
                throw;
            }
        }

        private void RegisterCorrelationRule(SigmaRule rule)
        {
            string? problem = SigmaCorrelationParser.Validate(rule.Correlation!);
            lock (_lock)
            {
                _rules.RemoveAll(r => string.Equals(r.Rule.Id, rule.Id, StringComparison.OrdinalIgnoreCase));
                RebuildIndicesUnderLock();
                var aliasMap = BuildAliasMapUnderLock();
                var correlation = rule.Correlation!;
                // A reference may be a rule ID or a name: two spellings of one detection would let a single event (or
                // two events of one detection) satisfy a temporal correlation. Compare what they resolve to.
                if (problem == null && correlation.Type is SigmaCorrelationType.Temporal or SigmaCorrelationType.TemporalOrdered &&
                    correlation.Rules.Select(r => aliasMap.TryGetValue(r, out var id) ? id : r).Distinct(StringComparer.OrdinalIgnoreCase).Count() != correlation.Rules.Count)
                {
                    problem = "temporal correlations must not reference the same rule twice";
                }

                if (problem != null)
                {
                    _correlations.Remove(rule.Id, aliasMap);
                }
                else
                {
                    _correlations.Register(rule, aliasMap);
                }
            }

            if (problem != null)
            {
                _logger.LogWarning("Rejected Sigma correlation rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(problem));
                return;
            }

            var c = rule.Correlation!;
            _logger.LogInformation(
                "Registered Sigma correlation rule '{Title}' ({Id}): {Type} over {Timespan} by [{GroupBy}] when {Condition}",
                SanitizeForLog(rule.Title),
                SanitizeForLog(rule.Id),
                c.Type,
                c.Timespan,
                SanitizeForLog(string.Join(", ", c.GroupBy)),
                SanitizeForLog(c.Condition.ToString()));
        }

        /// <inheritdoc />
        public void RegisterRules(IEnumerable<SigmaRule> rules)
        {
            if (rules == null) throw new ArgumentNullException(nameof(rules));
            foreach (var rule in rules)
            {
                RegisterRule(rule);
            }
        }

        /// <inheritdoc />
        public int WarmUpCorrelations(IEnumerable<TumLogEntry> history, DateTimeOffset nowUtc)
        {
            ArgumentNullException.ThrowIfNull(history);
            var timespans = _correlations.Rules.Where(r => r.Enabled && r.Correlation != null).Select(r => r.Correlation!.Timespan).ToList();
            if (timespans.Count == 0)
            {
                return 0;
            }

            // Replay the whole retained history in append order (the order live processing saw), not sorted by time
            // and not cut to a horizon: a threshold group's reset phase depends on every earlier match, so any shorter
            // replay can leave a different pending state than live processing did (a continuous burst shows it).
            // ponytail: O(ledger) evaluation at start-up; persist correlation state instead if that gets too slow.
            int replayed = 0;
            foreach (var entry in history.Where(e => e.TimestampUtc <= nowUtc))
            {
                _ = Evaluate(entry);
                replayed++;
            }

            _logger.LogInformation("Replayed {Count} ledger entries to restore Sigma correlation windows.", replayed);
            return replayed;
        }

        /// <inheritdoc />
        public IReadOnlyList<SigmaMatchResult> Evaluate(TumLogEntry entry)
        {
            if (entry == null) return Array.Empty<SigmaMatchResult>();

            List<CompiledSigmaRule> candidates;
            lock (_lock)
            {
                // In inverted index mode: if enabled rule set is small (<= 25), test enabled rules directly;
                // otherwise partition by logsource/category to skip irrelevant rules.
                var enabledRules = _rules.Where(r => r.Rule.Enabled).ToList();
                if (enabledRules.Count <= 25)
                {
                    candidates = enabledRules;
                }
                else
                {
                    var candidateSet = new HashSet<CompiledSigmaRule>(_universalRules);
                    var matchedCategories = ResolveTargetCategories(entry);

                    foreach (var cat in matchedCategories)
                    {
                        if (_indexedCategoryRules.TryGetValue(cat, out var catRules))
                        {
                            foreach (var r in catRules) candidateSet.Add(r);
                        }
                    }

                    // Anti-Bypass Guard: If payload contains signatures crossing domains
                    // (e.g. web SQLi/traversal or shell command in a disguised audit log),
                    // pull in relevant rule buckets defensively.
                    if (ContainsEvasiveSignatures(entry))
                    {
                        if (_indexedCategoryRules.TryGetValue("webserver", out var webRules))
                        {
                            foreach (var r in webRules) candidateSet.Add(r);
                        }
                        if (_indexedCategoryRules.TryGetValue("process_creation", out var procRules))
                        {
                            foreach (var r in procRules) candidateSet.Add(r);
                        }
                        if (_indexedCategoryRules.TryGetValue("ai_workload", out var aiRules))
                        {
                            foreach (var r in aiRules) candidateSet.Add(r);
                        }
                    }

                    candidates = new List<CompiledSigmaRule>(candidateSet);
                }
            }

            var matchedEntries = new List<(SigmaRule Rule, SigmaMatchResult Match)>();
            var matchedIdentifiers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var aliasMap = _aliasMap;
            for (int i = 0; i < candidates.Count; i++)
            {
                var item = candidates[i];
                try
                {
                    if (item.Evaluator(entry))
                    {
                        matchedIdentifiers.Add(item.Rule.Id);
                        // Only a name that resolves to this rule counts; a shadowed or ambiguous name must not feed another rule's correlation.
                        if (!string.IsNullOrWhiteSpace(item.Rule.Name) &&
                            aliasMap.TryGetValue(item.Rule.Name!, out string? owner) &&
                            string.Equals(owner, item.Rule.Id, StringComparison.OrdinalIgnoreCase))
                        {
                            matchedIdentifiers.Add(item.Rule.Name!);
                        }

                        var matchResult = new SigmaMatchResult
                        {
                            RuleId = item.Rule.Id,
                            RuleTitle = item.Rule.Title,
                            Level = item.Rule.Level,
                            MitreTechniques = item.Rule.GetMitreTechniques(),
                            LogId = entry.LogId,
                            MatchedAtUtc = DateTimeOffset.UtcNow
                        };
                        matchedEntries.Add((item.Rule, matchResult));
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Error evaluating Sigma rule '{Title}': {Message}", SanitizeForLog(item.Rule.Title), SanitizeForLog(ex.Message));
                }
            }

            // Capture suppression & correlation state from a single atomic snapshot so concurrent removal or toggle cannot desync base matches.
            var correlated = _correlations.Process(entry, matchedIdentifiers, out var suppressedSnapshot);
            if (correlated.Count == 0 && suppressedSnapshot.Ids.Count == 0 && suppressedSnapshot.Aliases.Count == 0)
            {
                return matchedEntries.Select(x => x.Match).ToList();
            }

            // Correlation matches first: they are the higher-signal finding (alert titles use the first match).
            correlated.AddRange(matchedEntries
                .Where(x => !SigmaCorrelationEngine.IsRuleSuppressed(x.Rule, suppressedSnapshot))
                .Select(x => x.Match));
            return correlated;
        }

        /// <inheritdoc />
        public void ClearRules()
        {
            lock (_lock)
            {
                _rules.Clear();
                _indexedCategoryRules.Clear();
                _universalRules.Clear();
                _correlations.Clear();
            }
        }

        /// <summary>
        /// Maps every correlation reference (rule id or name) to the detection rule id it resolves to.
        /// Ids always win; a name that equals some rule's id, or that several rules share, is left out
        /// so it can never resolve to (or feed, or suppress) the wrong rule. The result is also published
        /// to <see cref="_aliasMap"/> for <see cref="Evaluate"/>.
        /// </summary>
        private Dictionary<string, string> BuildAliasMapUnderLock()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var compiled in _rules)
            {
                map[compiled.Rule.Id] = compiled.Rule.Id;
            }

            var ids = new HashSet<string>(map.Keys, StringComparer.OrdinalIgnoreCase);
            var ambiguousNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var compiled in _rules)
            {
                string? name = compiled.Rule.Name;
                if (string.IsNullOrWhiteSpace(name) || ids.Contains(name) || ambiguousNames.Contains(name))
                {
                    continue; // empty, shadowed by an id, or already known to be ambiguous
                }

                if (!map.TryAdd(name, compiled.Rule.Id))
                {
                    map.Remove(name); // a second rule uses this name: neither keeps it
                    ambiguousNames.Add(name);
                }
            }

            _aliasMap = map;
            return map;
        }

        private static string SanitizeForLog(string? input) => SigmaLogText.Sanitize(input);

        /// <summary>
        /// A detection rule's <c>name</c> is a second identifier that correlations can reference, so it must not
        /// shadow another rule's id or name. Returns the conflicting rule's id, or null when there is no conflict.
        /// </summary>
        private string? FindIdentifierCollisionUnderLock(SigmaRule rule)
        {
            // ponytail: only detection rules are checked; correlations can't reference correlations yet.
            foreach (var other in _rules.Select(r => r.Rule))
            {
                if (string.Equals(other.Id, rule.Id, StringComparison.OrdinalIgnoreCase))
                {
                    continue; // same rule being replaced
                }

                bool nameHitsOther = !string.IsNullOrWhiteSpace(rule.Name) &&
                    (string.Equals(rule.Name, other.Id, StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(rule.Name, other.Name, StringComparison.OrdinalIgnoreCase));
                bool idHitsOtherName = !string.IsNullOrWhiteSpace(other.Name) &&
                    string.Equals(rule.Id, other.Name, StringComparison.OrdinalIgnoreCase);
                if (nameHitsOther || idHitsOtherName)
                {
                    return other.Id;
                }
            }

            return null;
        }

        private void RebuildIndicesUnderLock()
        {
            _indexedCategoryRules.Clear();
            _universalRules.Clear();

            foreach (var compiled in _rules)
            {
                if (!compiled.Rule.Enabled)
                {
                    continue;
                }

                string? category = compiled.Rule.LogSource?.Category?.Trim().ToLowerInvariant();
                if (!string.IsNullOrEmpty(category))
                {
                    if (!_indexedCategoryRules.TryGetValue(category, out var list))
                    {
                        list = new List<CompiledSigmaRule>();
                        _indexedCategoryRules[category] = list;
                    }
                    list.Add(compiled);
                }
                else
                {
                    // Universal rule without specific category
                    _universalRules.Add(compiled);
                }
            }
        }

        private static HashSet<string> ResolveTargetCategories(TumLogEntry entry)
        {
            var categories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Direct category string mapping
            categories.Add(entry.Category.ToString().ToLowerInvariant());

            // 2. Structural heuristics for Web
            if (!string.IsNullOrEmpty(entry.RequestPath) || !string.IsNullOrEmpty(entry.HttpMethod))
            {
                categories.Add("webserver");
                categories.Add("web");
                categories.Add("http");
            }

            // 3. EventName heuristics
            if (!string.IsNullOrEmpty(entry.EventName))
            {
                string ev = entry.EventName.ToLowerInvariant();
                if (ev.Contains("process") || ev.Contains("exec") || ev.Contains("cmd"))
                {
                    categories.Add("process_creation");
                    categories.Add("process");
                }
                if (ev.Contains("auth") || ev.Contains("login") || ev.Contains("session"))
                {
                    categories.Add("auth");
                    categories.Add("authentication");
                    categories.Add("identity");
                }
                if (ev.Contains("ai") || ev.Contains("chat") || ev.Contains("llm") || ev.Contains("agent"))
                {
                    categories.Add("ai_workload");
                    categories.Add("ai");
                }
                if (ev.Contains("file") || ev.Contains("io") || ev.Contains("write") || ev.Contains("read"))
                {
                    categories.Add("file_event");
                    categories.Add("file_access");
                }
                if (ev.Contains("net") || ev.Contains("conn") || ev.Contains("dns") || ev.Contains("firewall"))
                {
                    categories.Add("network_traffic");
                    categories.Add("firewall");
                }
            }

            return categories;
        }

        private static bool ContainsEvasiveSignatures(TumLogEntry entry)
        {
            if (string.IsNullOrEmpty(entry.PayloadSanitized)) return false;
            string p = entry.PayloadSanitized;
            return p.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("powershell", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("/bin/sh", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("/bin/bash", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("UNION SELECT", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("OR 1=1", StringComparison.OrdinalIgnoreCase) ||
                   p.Contains("ignore all previous instructions", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// The rule as written OR the rule evaluated on evasion-normalized text (<see cref="SigmaEvasionNormalizer"/>),
        /// decided per whole rule: the normalized form can add matches but never suppress one (a normalized `not`
        /// filter can't hide an event the raw rule matches).
        /// </summary>
        private Func<TumLogEntry, bool>? CompileEvasionResistant(SigmaRule rule)
        {
            var raw = CompileRuleExpression(rule, normalized: false);
            bool hasContains = rule.Selections?.Values.Any(f => f != null && f.Keys.Any(k => k.Split('|').Skip(1)
                .Any(m => m.Trim().Equals("contains", StringComparison.OrdinalIgnoreCase)))) == true;
            var normalizedForm = raw != null && hasContains ? CompileRuleExpression(rule, normalized: true) : null;
            return normalizedForm == null ? raw : entry => raw!(entry) || normalizedForm(entry);
        }

        private Func<TumLogEntry, bool>? CompileRuleExpression(SigmaRule rule, bool normalized)
        {
            if (rule.Selections == null || rule.Selections.Count == 0)
            {
                return null;
            }

            var entryParam = Expression.Parameter(typeof(TumLogEntry), "entry");
            var selectorExpressions = new Dictionary<string, Expression>(StringComparer.OrdinalIgnoreCase);

            foreach (var kvp in rule.Selections)
            {
                string selectorName = kvp.Key;
                var fieldDict = kvp.Value;
                if (fieldDict == null || fieldDict.Count == 0)
                {
                    return null;
                }

                var fieldExpressions = new List<Expression>();

                foreach (var fieldKvp in fieldDict)
                {
                    string fieldWithModifier = fieldKvp.Key;
                    var values = fieldKvp.Value;
                    if (values == null || values.Count == 0)
                    {
                        return null;
                    }

                    string[] parts = fieldWithModifier.Split('|');
                    string fieldName = parts[0].Trim();

                    var propExpr = ResolvePropertyExpression(entryParam, fieldName);
                    if (propExpr == null)
                    {
                        _logger.LogWarning("Unmapped Sigma field '{FieldName}' in rule '{Title}' ({Id}); failing closed.", SanitizeForLog(fieldName), SanitizeForLog(rule.Title), SanitizeForLog(rule.Id));
                        return null;
                    }

                    if (!SigmaModifiers.TryParse(parts.Skip(1), out var modifiers, out string? modifierError))
                    {
                        _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(modifierError));
                        return null;
                    }

                    // Each value expands to its variants (windash / base64 forms): any variant matches the value.
                    // Values combine with OR, or with AND under the `all` modifier.
                    var valueExpressions = new List<Expression>();
                    foreach (var val in values)
                    {
                        var variantExpressions = new List<Expression>();
                        foreach (string variant in modifiers.ExpandValue(val))
                        {
                            var variantExpr = BuildFieldComparison(propExpr, variant, modifiers, normalized, out string? valueError);
                            if (variantExpr == null)
                            {
                                _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): {Problem}.", SanitizeForLog(rule.Title), SanitizeForLog(rule.Id),
                                    SanitizeForLog(valueError ?? $"value '{val}' cannot be compared with field '{fieldName}' using '{fieldWithModifier}'"));
                                return null;
                            }

                            variantExpressions.Add(variantExpr);
                        }

                        if (variantExpressions.Count == 0)
                        {
                            _logger.LogWarning("Rejected Sigma rule '{Title}' ({Id}): value '{Value}' of '{Field}' expands to no comparable form (empty base64offset value, or too many windash positions).",
                                SanitizeForLog(rule.Title), SanitizeForLog(rule.Id), SanitizeForLog(val), SanitizeForLog(fieldWithModifier));
                            return null;
                        }

                        valueExpressions.Add(variantExpressions.Aggregate(Expression.OrElse));
                    }

                    fieldExpressions.Add(modifiers.All
                        ? valueExpressions.Aggregate(Expression.AndAlso)
                        : valueExpressions.Aggregate(Expression.OrElse));
                }

                if (fieldExpressions.Count == 0)
                {
                    return null;
                }

                Expression combinedFields = fieldExpressions[0];
                for (int f = 1; f < fieldExpressions.Count; f++)
                {
                    combinedFields = Expression.AndAlso(combinedFields, fieldExpressions[f]);
                }
                selectorExpressions[selectorName] = combinedFields;
            }

            // Build condition expression tree with parentheses, NOT, AND, OR precedence
            if (!TryBuildConditionExpression(rule.Condition, selectorExpressions, out var conditionExpr))
            {
                return null;
            }

            var lambda = Expression.Lambda<Func<TumLogEntry, bool>>(conditionExpr, entryParam);
            return lambda.Compile();
        }

        private static bool TryBuildConditionExpression(
            string condition,
            Dictionary<string, Expression> selectors,
            out Expression result)
        {
            string normalized = string.IsNullOrWhiteSpace(condition) ? "selection" : condition.Trim();
            var tokens = TokenizeCondition(normalized);
            if (tokens.Count == 0)
            {
                result = Expression.Constant(false);
                return false;
            }

            int index = 0;
            bool ok = TryParseOr(tokens, ref index, selectors, out result);
            if (!ok || index != tokens.Count)
            {
                result = Expression.Constant(false);
                return false;
            }

            return true;
        }

        private static List<string> TokenizeCondition(string condition)
        {
            var tokens = new List<string>();
            int i = 0;
            while (i < condition.Length)
            {
                char c = condition[i];
                if (char.IsWhiteSpace(c))
                {
                    i++;
                    continue;
                }

                if (c == '(' || c == ')')
                {
                    tokens.Add(c.ToString());
                    i++;
                    continue;
                }

                int start = i;
                while (i < condition.Length && !char.IsWhiteSpace(condition[i]) && condition[i] != '(' && condition[i] != ')')
                {
                    i++;
                }
                tokens.Add(condition.Substring(start, i - start));
            }
            return tokens;
        }

        private static bool TryParseOr(List<string> tokens, ref int index, Dictionary<string, Expression> selectors, out Expression expr)
        {
            if (!TryParseAnd(tokens, ref index, selectors, out expr))
            {
                return false;
            }

            while (index < tokens.Count && tokens[index].Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseAnd(tokens, ref index, selectors, out var right))
                {
                    return false;
                }
                expr = Expression.OrElse(expr, right);
            }

            return true;
        }

        private static bool TryParseAnd(List<string> tokens, ref int index, Dictionary<string, Expression> selectors, out Expression expr)
        {
            if (!TryParseNot(tokens, ref index, selectors, out expr))
            {
                return false;
            }

            while (index < tokens.Count && tokens[index].Equals("and", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var right))
                {
                    return false;
                }
                expr = Expression.AndAlso(expr, right);
            }

            return true;
        }

        private static bool TryParseNot(List<string> tokens, ref int index, Dictionary<string, Expression> selectors, out Expression expr)
        {
            if (index < tokens.Count && tokens[index].Equals("not", StringComparison.OrdinalIgnoreCase))
            {
                index++;
                if (!TryParseNot(tokens, ref index, selectors, out var inner))
                {
                    expr = Expression.Constant(false);
                    return false;
                }
                expr = Expression.Not(inner);
                return true;
            }

            return TryParsePrimary(tokens, ref index, selectors, out expr);
        }

        private static bool TryParsePrimary(List<string> tokens, ref int index, Dictionary<string, Expression> selectors, out Expression expr)
        {
            if (index >= tokens.Count)
            {
                expr = Expression.Constant(false);
                return false;
            }

            string token = tokens[index];
            if (token == "(")
            {
                index++;
                if (!TryParseOr(tokens, ref index, selectors, out expr))
                {
                    return false;
                }

                if (index >= tokens.Count || tokens[index] != ")")
                {
                    expr = Expression.Constant(false);
                    return false;
                }

                index++;
                return true;
            }

            if (token == ")" ||
                token.Equals("and", StringComparison.OrdinalIgnoreCase) ||
                token.Equals("or", StringComparison.OrdinalIgnoreCase))
            {
                expr = Expression.Constant(false);
                return false;
            }

            index++;
            if (selectors.TryGetValue(token, out var selExpr))
            {
                expr = selExpr;
                return true;
            }

            expr = Expression.Constant(false);
            return false;
        }

        private static Expression? ResolvePropertyExpression(ParameterExpression entryParam, string fieldName)
        {
            if (!SigmaFieldMap.TryResolve(fieldName, out string mappedName)) return null;

            var prop = typeof(TumLogEntry).GetProperty(mappedName);
            if (prop == null) return null;

            return Expression.Property(entryParam, prop);
        }

        private static Expression? BuildFieldComparison(Expression propExpr, string value, SigmaModifiers modifiers, bool normalized, out string? error)
        {
            error = null;
            var comparisonConst = Expression.Constant(StringComparison.OrdinalIgnoreCase);

            // Handle string properties
            if (propExpr.Type == typeof(string))
            {
                var valConst = Expression.Constant(value, typeof(string));
                var notNullCheck = Expression.NotEqual(propExpr, Expression.Constant(null, typeof(string)));

                Expression matchExpr;
                switch (modifiers.Match)
                {
                    case SigmaMatch.Contains:
                        // The normalized rule form compares canonical text with the canonical value. A value that
                        // normalizes to nothing (e.g. only zero-width characters) keeps its raw comparison, so it
                        // can't turn into "matches everything".
                        string canonicalValue = SigmaEvasionNormalizer.Normalize(value);
                        matchExpr = normalized && (canonicalValue.Length > 0 || value.Length == 0)
                            ? Expression.Call(
                                Expression.Call(SigmaEvasionNormalizer.NormalizeMethod, propExpr),
                                StringContainsMethod,
                                Expression.Constant(canonicalValue, typeof(string)),
                                comparisonConst)
                            : Expression.Call(propExpr, StringContainsMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.StartsWith:
                        matchExpr = Expression.Call(propExpr, StringStartsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.EndsWith:
                        matchExpr = Expression.Call(propExpr, StringEndsWithMethod, valConst, comparisonConst);
                        break;
                    case SigmaMatch.Regex:
                        if (!SigmaModifiers.TryCreateRegex(value, out var regex, out error))
                        {
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.RegexIsMatchMethod, Expression.Constant(regex), propExpr);
                        break;
                    case SigmaMatch.Cidr:
                        if (!System.Net.IPNetwork.TryParse(value.Trim(), out var network))
                        {
                            error = $"'{value}' is not a valid CIDR network";
                            return null;
                        }

                        matchExpr = Expression.Call(SigmaModifiers.CidrContainsMethod, Expression.Constant(network), propExpr);
                        break;
                    default:
                        matchExpr = Expression.Call(propExpr, StringEqualsMethod, valConst, comparisonConst);
                        break;
                }

                return Expression.AndAlso(notNullCheck, matchExpr);
            }

            // Handle nullable int properties (e.g. StatusCode): exact match only.
            if (propExpr.Type == typeof(int?))
            {
                if (modifiers.Match != SigmaMatch.Exact)
                {
                    error = $"modifier '{modifiers.Match}' is not supported on numeric fields";
                    return null;
                }

                if (int.TryParse(value, out int intVal))
                {
                    var valConst = Expression.Constant((int?)intVal, typeof(int?));
                    return Expression.Equal(propExpr, valConst);
                }
            }

            return null;
        }
    }
}
