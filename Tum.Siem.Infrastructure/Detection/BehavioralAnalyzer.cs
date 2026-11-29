// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text.RegularExpressions;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Per-source behavioral scoring. Each check fires once per episode (not on every following event) and reports the
/// numbers behind it.
/// <list type="bullet">
/// <item>Machine cadence: the last <see cref="CadenceWindow"/> events from a source arrive with a mean gap under
/// <see cref="MaxMachineMeanGap"/> and a coefficient of variation under <see cref="MaxMachineCv"/> (humans jitter).</item>
/// <item>Low-and-slow: failure events from one source reach <see cref="LowSlow24h"/> in 24 h or <see cref="LowSlow7d"/>
/// in 7 d while never forming a burst (no <see cref="BurstCount"/> within <see cref="BurstWindow"/>), i.e. paced under
/// fixed Sigma thresholds.</item>
/// <item>High entropy: a token of at least <see cref="MinTokenLength"/> chars with Shannon entropy at or above
/// <see cref="MinEntropy"/> bits/char (base64/hex blobs, packed or encrypted arguments).</item>
/// </list>
/// ponytail: in-memory state per source, capped at <see cref="MaxSources"/> (oldest evicted), so it resets on restart
/// and is per instance; a shared store (ClickHouse aggregates) is the upgrade path for multi-replica or multi-week windows.
/// </summary>
public sealed class BehavioralAnalyzer : IBehavioralAnalyzer
{
    internal const int CadenceWindow = 12;
    internal static readonly TimeSpan MaxMachineMeanGap = TimeSpan.FromSeconds(2);
    internal const double MaxMachineCv = 0.15;
    internal const int LowSlow24h = 20;
    internal const int LowSlow7d = 60;
    internal const int BurstCount = 5;
    internal static readonly TimeSpan BurstWindow = TimeSpan.FromMinutes(5);
    internal const int MinTokenLength = 24;
    internal const double MinEntropy = 4.5;
    internal const int MaxSources = 50_000;

    private static readonly Regex TokenSplit = new(@"[\s""'<>(),;&|?=]+", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly Regex Base64Token = new(@"^[A-Za-z0-9+/]{40,}={0,2}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly Regex HexToken = new(@"^[0-9a-fA-F]{48,}$", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));
    private static readonly string[] FailureMarkers = ["FAIL", "DENIED", "INVALID", "UNAUTHORIZED", "REJECT"];

    private sealed class SourceState
    {
        public readonly Queue<DateTimeOffset> Recent = new();         // last CadenceWindow arrivals (any event)
        public readonly Queue<DateTimeOffset> Failures = new();       // failure arrivals within 7 d
        public DateTimeOffset LastSeen;
        public DateTimeOffset? CadenceReportedUntil;
        public bool BurstSeen;
        public bool LowSlowReported;
    }

    private readonly Dictionary<string, SourceState> _sources = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public BehavioralAnalyzer(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    public IReadOnlyList<BehavioralFinding> Observe(TumLogEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var findings = new List<BehavioralFinding>();
        string source = string.IsNullOrWhiteSpace(entry.ClientIp) ? "unknown" : entry.ClientIp.Trim();
        DateTimeOffset at = entry.TimestampUtc == default ? _time.GetUtcNow() : entry.TimestampUtc;

        if (HighEntropyToken(string.Join(" ", entry.PayloadSanitized, entry.RequestPath)) is { } blob)
        {
            findings.Add(new BehavioralFinding
            {
                Kind = BehavioralFindingKinds.HighEntropyPayload,
                Source = source,
                Score = Math.Min(100, 40 + Math.Max(0, blob.Entropy - MinEntropy) * 40 + Math.Min(20, blob.Length / 20.0)),
                Summary = $"{(blob.Encoding == "none" ? "High-entropy" : blob.Encoding)} token ({blob.Length} chars, {blob.Entropy:F2} bits/char) in {entry.EventName}",
                Features = new Dictionary<string, string>
                {
                    ["encoding"] = blob.Encoding,
                    ["tokenLength"] = blob.Length.ToString(CultureInfo.InvariantCulture),
                    ["entropyBitsPerChar"] = blob.Entropy.ToString("F2", CultureInfo.InvariantCulture),
                    ["tokenPrefix"] = blob.Token[..Math.Min(12, blob.Token.Length)]
                }
            });
        }

        lock (_lock)
        {
            var state = StateFor(source, at);
            state.LastSeen = at;

            state.Recent.Enqueue(at);
            while (state.Recent.Count > CadenceWindow)
            {
                state.Recent.Dequeue();
            }

            if (state.Recent.Count == CadenceWindow && Cadence(state.Recent) is { } cadence &&
                (state.CadenceReportedUntil is null || at > state.CadenceReportedUntil))
            {
                state.CadenceReportedUntil = at + TimeSpan.FromMinutes(10);   // one finding per 10-minute episode
                findings.Add(new BehavioralFinding
                {
                    Kind = BehavioralFindingKinds.MachineCadence,
                    Source = source,
                    Score = Math.Min(100, 60 + (MaxMachineCv - cadence.Cv) / MaxMachineCv * 30),
                    Summary = $"{CadenceWindow} events at {cadence.MeanMs:F0} ms mean gap with CV {cadence.Cv:F3}: machine-paced",
                    Features = new Dictionary<string, string>
                    {
                        ["events"] = CadenceWindow.ToString(CultureInfo.InvariantCulture),
                        ["meanGapMs"] = cadence.MeanMs.ToString("F0", CultureInfo.InvariantCulture),
                        ["coefficientOfVariation"] = cadence.Cv.ToString("F3", CultureInfo.InvariantCulture)
                    }
                });
            }

            if (IsFailure(entry))
            {
                state.Failures.Enqueue(at);
                while (state.Failures.Count > 0 && at - state.Failures.Peek() > TimeSpan.FromDays(7))
                {
                    state.Failures.Dequeue();
                }

                int inBurstWindow = state.Failures.Count(t => at - t <= BurstWindow);
                state.BurstSeen |= inBurstWindow >= BurstCount;
                int in24h = state.Failures.Count(t => at - t <= TimeSpan.FromHours(24));
                int in7d = state.Failures.Count;

                // Bursts are Sigma's job; this catches the attacker who never forms one.
                if (!state.BurstSeen && !state.LowSlowReported && (in24h >= LowSlow24h || in7d >= LowSlow7d))
                {
                    state.LowSlowReported = true;
                    findings.Add(new BehavioralFinding
                    {
                        Kind = BehavioralFindingKinds.LowAndSlow,
                        Source = source,
                        Score = Math.Min(100, 50 + in24h + in7d / 4.0),
                        Summary = $"{in24h} failures in 24 h / {in7d} in 7 d, never {BurstCount} within {BurstWindow.TotalMinutes:F0} min: paced under burst thresholds",
                        Features = new Dictionary<string, string>
                        {
                            ["failures24h"] = in24h.ToString(CultureInfo.InvariantCulture),
                            ["failures7d"] = in7d.ToString(CultureInfo.InvariantCulture),
                            ["maxInBurstWindow"] = inBurstWindow.ToString(CultureInfo.InvariantCulture)
                        }
                    });
                }
            }
        }

        return findings;
    }

    private SourceState StateFor(string source, DateTimeOffset at)
    {
        if (!_sources.TryGetValue(source, out var state))
        {
            if (_sources.Count >= MaxSources)
            {
                // Evict the least recently seen 10% in one pass (amortized).
                foreach (var key in _sources.OrderBy(kv => kv.Value.LastSeen).Take(MaxSources / 10).Select(kv => kv.Key).ToList())
                {
                    _sources.Remove(key);
                }
            }

            state = new SourceState { LastSeen = at };
            _sources[source] = state;
        }

        return state;
    }

    private static (double MeanMs, double Cv)? Cadence(IEnumerable<DateTimeOffset> arrivals)
    {
        var times = arrivals.OrderBy(t => t).ToList();
        var gaps = times.Zip(times.Skip(1), (a, b) => (b - a).TotalMilliseconds).ToList();
        double mean = gaps.Average();
        if (mean <= 0 || mean > MaxMachineMeanGap.TotalMilliseconds)
        {
            return null;
        }

        double sd = Math.Sqrt(gaps.Sum(g => (g - mean) * (g - mean)) / gaps.Count);
        double cv = sd / mean;
        return cv < MaxMachineCv ? (mean, cv) : null;
    }

    private static bool IsFailure(TumLogEntry e)
    {
        string name = e.EventName ?? string.Empty;
        return FailureMarkers.Any(m => name.Contains(m, StringComparison.OrdinalIgnoreCase)) ||
               e.StatusCode is 401 or 403;
    }

    /// <summary>The most suspicious token: one at or above the entropy threshold, or a long base64/hex blob (encoded
    /// data such as UTF-16 PowerShell has lower per-char entropy but is still an obfuscation signal).</summary>
    private static (string Token, int Length, double Entropy, string Encoding)? HighEntropyToken(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }

        string[] tokens;
        try
        {
            tokens = TokenSplit.Split(text);
        }
        catch (RegexMatchTimeoutException)
        {
            return null;
        }

        (string, int, double, string)? best = null;
        foreach (string token in tokens)
        {
            if (token.Length < MinTokenLength || token.StartsWith('[') /* redaction markers */)
            {
                continue;
            }

            double h = ShannonEntropy(token);
            string encoding = EncodingOf(token);
            if ((h >= MinEntropy || encoding != "none") && (best is null || h > best.Value.Item3))
            {
                best = (token, token.Length, h, encoding);
            }
        }

        return best;
    }

    private static string EncodingOf(string token)
    {
        try
        {
            // Exact SHA-256/512 lengths are file or record hashes (FIM, ledger), not encoded payloads.
            if (HexToken.IsMatch(token) && token.Length is not (64 or 128))
            {
                return "hex";
            }

            if (Base64Token.IsMatch(token) && token.Length % 4 == 0 &&
                Convert.TryFromBase64String(token, new byte[token.Length], out _) &&
                token.Any(char.IsUpper) && token.Any(char.IsLower) && token.Any(char.IsDigit))
            {
                return "base64";
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return "none";
    }

    internal static double ShannonEntropy(string s)
    {
        var counts = new Dictionary<char, int>();
        foreach (char c in s)
        {
            counts[c] = counts.TryGetValue(c, out int n) ? n + 1 : 1;
        }

        double h = 0;
        foreach (int n in counts.Values)
        {
            double p = (double)n / s.Length;
            h -= p * Math.Log2(p);
        }

        return h;
    }
}
