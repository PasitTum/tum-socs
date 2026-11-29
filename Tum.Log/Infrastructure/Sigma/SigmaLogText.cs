// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Makes user-supplied rule text (titles, ids, file names, error messages) safe to write to logs.
    /// Kept for existing Sigma callers; delegates to the project-wide <see cref="LogText"/>.
    /// </summary>
    public static class SigmaLogText
    {
        /// <summary>Removes control characters, including CR/LF, so a value cannot forge extra log lines.</summary>
        public static string Sanitize(string? input) => LogText.Sanitize(input);
    }
}
