// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>How a (possibly transformed) value is compared with the field.</summary>
    public enum SigmaMatch { Exact, Contains, StartsWith, EndsWith, Regex, Cidr }

    /// <summary>
    /// A parsed Sigma value-modifier chain (the part after the field name: <c>Field|base64offset|contains|all</c>).
    /// Supported: <c>contains</c>, <c>startswith</c>, <c>endswith</c>, <c>re</c>, <c>cidr</c>, <c>all</c>, <c>base64</c>,
    /// <c>base64offset</c>, <c>windash</c>. Anything else rejects the rule instead of silently matching exactly.
    /// </summary>
    public sealed class SigmaModifiers
    {
        /// <summary>Per-match regex budget: a pathological pattern or input cannot stall ingestion (ReDoS).</summary>
        public static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);

        internal static readonly MethodInfo RegexIsMatchMethod =
            typeof(SigmaModifiers).GetMethod(nameof(SafeIsMatch), BindingFlags.NonPublic | BindingFlags.Static)!;

        internal static readonly MethodInfo CidrContainsMethod =
            typeof(SigmaModifiers).GetMethod(nameof(CidrContains), BindingFlags.NonPublic | BindingFlags.Static)!;

        private static readonly string[] DashVariants = { "-", "/", "–", "—", "―" };
        private static readonly Regex WindowsDashRegex = new(@"(?<!\w)[-/–—―](?=\w)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

        public SigmaMatch Match { get; private set; } = SigmaMatch.Exact;
        public bool All { get; private set; }
        public bool Base64 { get; private set; }
        public bool Base64Offset { get; private set; }
        public bool WindowsDash { get; private set; }

        public static bool TryParse(IEnumerable<string> rawModifiers, out SigmaModifiers modifiers, out string? error)
        {
            modifiers = new SigmaModifiers();
            error = null;
            foreach (string raw in rawModifiers)
            {
                string modifier = raw.Trim().ToLowerInvariant();
                switch (modifier)
                {
                    case "contains": error = modifiers.SetMatch(SigmaMatch.Contains); break;
                    case "startswith": error = modifiers.SetMatch(SigmaMatch.StartsWith); break;
                    case "endswith": error = modifiers.SetMatch(SigmaMatch.EndsWith); break;
                    case "re": error = modifiers.SetMatch(SigmaMatch.Regex); break;
                    case "cidr": error = modifiers.SetMatch(SigmaMatch.Cidr); break;
                    case "all": modifiers.All = true; break;
                    case "base64": modifiers.Base64 = true; break;
                    case "base64offset": modifiers.Base64Offset = true; break;
                    case "windash": modifiers.WindowsDash = true; break;
                    default:
                        error = $"unsupported Sigma modifier '{raw.Trim()}'";
                        break;
                }

                if (error != null)
                {
                    return false;
                }
            }

            if ((modifiers.Base64 || modifiers.Base64Offset) && modifiers.Match is SigmaMatch.Regex or SigmaMatch.Cidr)
            {
                error = "base64/base64offset cannot be combined with re or cidr";
                return false;
            }

            if (modifiers.Base64 && modifiers.Base64Offset)
            {
                error = "base64 and base64offset are mutually exclusive";
                return false;
            }

            return true;
        }

        private string? SetMatch(SigmaMatch match)
        {
            if (Match != SigmaMatch.Exact && Match != match)
            {
                return $"conflicting Sigma match modifiers '{Match}' and '{match}'";
            }

            Match = match;
            return null;
        }

        /// <summary>The literal values to compare for one rule value, after windash and base64 transforms (any one matching counts).</summary>
        public IEnumerable<string> ExpandValue(string value)
        {
            IEnumerable<string> values = WindowsDash ? ExpandWindowsDash(value) : new[] { value };
            if (Base64)
            {
                values = values.Select(v => Convert.ToBase64String(Encoding.UTF8.GetBytes(v)));
            }
            else if (Base64Offset)
            {
                values = values.SelectMany(Base64OffsetVariants);
            }

            return values.Distinct(StringComparer.Ordinal).ToList();
        }

        /// <summary>Dash positions expanded per value: 5^n variants. ponytail: cap; switch to a regex matcher if rules need more.</summary>
        internal const int MaxWindowsDashPositions = 4;

        /// <summary>
        /// Every permutation of Windows dash forms (<c>-</c>, <c>/</c>, en/em dash, bar) over the command-line flag dashes
        /// at word starts: each position varies independently, as the Sigma spec requires. Empty when the value has more
        /// than <see cref="MaxWindowsDashPositions"/> positions (the rule is then rejected rather than half-matched).
        /// </summary>
        internal static IEnumerable<string> ExpandWindowsDash(string value)
        {
            var positions = WindowsDashRegex.Matches(value);
            if (positions.Count > MaxWindowsDashPositions)
            {
                return Array.Empty<string>();
            }

            IEnumerable<string> results = new[] { string.Empty };
            int copied = 0;
            foreach (Match position in positions)
            {
                string literal = value[copied..position.Index];
                results = results.SelectMany(prefix => DashVariants.Select(dash => prefix + literal + dash)).ToList();
                copied = position.Index + position.Length;
            }

            string tail = value[copied..];
            return results.Select(prefix => prefix + tail).ToList();
        }

        /// <summary>
        /// The three base64 encodings of <paramref name="value"/> as it would appear at byte offsets 0, 1 and 2 inside a larger
        /// encoded blob, trimmed to the characters that don't depend on the surrounding bytes (same scheme as pySigma).
        /// </summary>
        internal static IEnumerable<string> Base64OffsetVariants(string value)
        {
            byte[] raw = Encoding.UTF8.GetBytes(value);
            int[] startOffsets = { 0, 2, 3 };
            int?[] endOffsets = { null, -3, -2 };
            for (int i = 0; i < 3; i++)
            {
                byte[] shifted = new byte[i + raw.Length];
                Array.Fill(shifted, (byte)' ', 0, i);
                raw.CopyTo(shifted, i);
                string encoded = Convert.ToBase64String(shifted);

                int start = startOffsets[i];
                int? endOffset = endOffsets[(raw.Length + i) % 3];
                int end = endOffset is int e ? encoded.Length + e : encoded.Length;
                if (end > start)
                {
                    yield return encoded[start..end];
                }
            }
        }

        internal static bool TryCreateRegex(string pattern, out Regex regex, out string? error)
        {
            try
            {
                regex = new Regex(pattern, RegexOptions.CultureInvariant, RegexTimeout);
                error = null;
                return true;
            }
            catch (ArgumentException ex)
            {
                regex = null!;
                error = $"invalid regular expression '{pattern}': {ex.Message}";
                return false;
            }
        }

        /// <summary>A match that runs out of its time budget counts as no match rather than stalling ingestion.</summary>
        private static bool SafeIsMatch(Regex regex, string input)
        {
            try
            {
                return regex.IsMatch(input);
            }
            catch (RegexMatchTimeoutException)
            {
                return false;
            }
        }

        private static bool CidrContains(IPNetwork network, string input)
        {
            if (!IPAddress.TryParse(input.Trim(), out var address))
            {
                return false;
            }

            if (address.IsIPv4MappedToIPv6 && network.BaseAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            {
                address = address.MapToIPv4();
            }

            return network.Contains(address);
        }
    }
}
