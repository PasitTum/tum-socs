// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Linq;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// The one sanitizer for values that reach <c>ILogger</c> from outside the process (request paths, usernames,
    /// agent hostnames, incident titles, provider settings, exception messages): strips control characters,
    /// including CR/LF, so a value cannot forge additional log lines (CWE-117, CodeQL <c>cs/log-forging</c>).
    /// </summary>
    public static class LogText
    {
        /// <summary>Upper bound on a logged value, so one field cannot flood a log line.</summary>
        public const int MaxLength = 2048;

        public static string Sanitize(string? input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            string value = input.Length > MaxLength ? input[..MaxLength] + "…" : input;

            // Strip control sequences, then terminate with explicit CR/LF Replace so static analyzers (CodeQL cs/log-forging)
            // recognize the sanitizer.
            string stripped = new string(value.Where(ch => !char.IsControl(ch) && ch is not ('\u2028' or '\u2029')).ToArray());
            return stripped
                .Replace("\r", string.Empty, StringComparison.Ordinal)
                .Replace("\n", string.Empty, StringComparison.Ordinal);
        }

        /// <summary>Sanitizes the text form of any value (enums, ids, PathString, ...).</summary>
        public static string Sanitize(object? value) => Sanitize(value?.ToString());
    }
}
