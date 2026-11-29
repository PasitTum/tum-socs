// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Linq;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Makes user-supplied rule text (titles, ids, file names, error messages) safe to write to logs.
    /// Shared by the Sigma engine and the rule loader so every log line uses the same sanitizer.
    /// </summary>
    public static class SigmaLogText
    {
        /// <summary>Removes control characters, including CR/LF, so a value cannot forge extra log lines.</summary>
        public static string Sanitize(string? input)
        {
            if (string.IsNullOrEmpty(input))
            {
                return string.Empty;
            }

            // Strip control sequences, then terminate with explicit CR/LF Replace so static analyzers (CodeQL cs/log-forging) recognize the sanitizer.
            string stripped = new string(input.Where(ch => !char.IsControl(ch)).ToArray());
            return stripped
                .Replace("\r", string.Empty, StringComparison.Ordinal)
                .Replace("\n", string.Empty, StringComparison.Ordinal);
        }
    }
}
