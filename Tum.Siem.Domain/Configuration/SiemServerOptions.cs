// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Strongly-typed configuration options for the TUM OpenSIEM Server.
/// </summary>
public sealed class SiemServerOptions
{
    public const string SectionName = "Siem";

    public string ApplicationName { get; set; } = "TUM-OpenSIEM-Core";
    public string Environment { get; set; } = "Production";
    public bool EnableAutoPiiMasking { get; set; } = true;
    public bool EnableThreatDetection { get; set; } = true;
    public bool EnableMerkleChaining { get; set; } = true;

    /// <summary>
    /// Demo and lab tools (sample dataset catalog and loader in the API; attack simulator, dataset loader and cyber
    /// range in the console). Off by default: on a production node they would inject synthetic events into the
    /// WORM ledger and fire real alerts. Turn on only for demos and test environments (<c>Siem:EnableDemoTools</c>).
    /// </summary>
    public bool EnableDemoTools { get; set; }
    public int WormRetentionDays { get; set; } = 90;
    public string StorageDirectory { get; set; } = "tum_logs";
    public int RecentEntryCacheSize { get; set; } = 10_000;
    public string RulesDirectory { get; set; } = "rules";

    /// <summary>
    /// HMAC-SHA256 key (at least 32 characters) that signs SOAR automation webhooks and verifies the automation's
    /// callbacks (<c>Siem:SoarWebhookSigningKey</c>). Unset: webhooks are sent unsigned and callbacks are refused.
    /// </summary>
    public string? SoarWebhookSigningKey { get; set; }
    public double AlertRiskThreshold { get; set; } = 70.0;
    public string NtpServerHost { get; set; } = "pool.ntp.org";
    public string DisplayCalendar { get; set; } = DisplayCalendarSystems.DefaultCalendar;
    public string DisplayTimeZone { get; set; } = DisplayCalendarSystems.DefaultTimeZone;
    public string[] CorsOrigins { get; set; } = ["http://localhost:5173", "http://localhost:5200"];
}
