// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>Latest verified clock offset against the configured NTP source (WORM timestamps are only as good as the clock).</summary>
public interface ITimeSyncStatus
{
    /// <summary>The last measurement, or null before the first check completes.</summary>
    TimeSyncSnapshot? Current { get; }
}
