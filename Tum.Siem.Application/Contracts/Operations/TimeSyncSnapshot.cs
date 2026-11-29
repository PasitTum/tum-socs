// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Operations;

/// <summary>One NTP check of the local clock.</summary>
/// <param name="Server">NTP host queried.</param>
/// <param name="CheckedAtUtc">When the check completed (local clock).</param>
/// <param name="Offset">Server time minus local time; null when the check failed.</param>
/// <param name="Stratum">Stratum reported by the server (1 = primary reference clock); null when the check failed.</param>
/// <param name="Synchronized">Offset within the allowed drift and the server is a valid, synchronized source.</param>
/// <param name="Error">Why the check failed or was not trusted, if it was not.</param>
public sealed record TimeSyncSnapshot(
    string Server,
    DateTimeOffset CheckedAtUtc,
    TimeSpan? Offset,
    int? Stratum,
    bool Synchronized,
    string? Error);
