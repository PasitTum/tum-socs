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
    public string NtpServerHost { get; set; } = "time.navy.mi.th";
    public string[] CorsOrigins { get; set; } = ["http://localhost:5173", "http://localhost:5200"];
}
