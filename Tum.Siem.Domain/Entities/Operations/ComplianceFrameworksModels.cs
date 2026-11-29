// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Operations;

public sealed record ComplianceControlCheckDto
{
    public string ControlId { get; init; } = string.Empty;
    public string Requirement { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Status { get; init; } = "Pass"; // Pass | Warning | Fail
    public string Evidence { get; init; } = string.Empty;
}

public sealed record ComplianceFrameworkEventDto
{
    public string LogId { get; init; } = string.Empty;
    public DateTimeOffset TimestampUtc { get; init; }
    public string EventName { get; init; } = string.Empty;
    public string Severity { get; init; } = "Information";
    public string ClientIp { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
}

public sealed record ComplianceFrameworkReportDto
{
    public string FrameworkId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public double ScorePercent { get; init; }
    public string OverallStatus { get; init; } = "Compliant";
    public int PassedCount { get; init; }
    public int WarningCount { get; init; }
    public int FailedCount { get; init; }
    public DateTimeOffset EvaluatedAtUtc { get; init; }
    public IReadOnlyList<ComplianceControlCheckDto> Controls { get; init; } = Array.Empty<ComplianceControlCheckDto>();
    public IReadOnlyList<ComplianceFrameworkEventDto> RecentEvents { get; init; } = Array.Empty<ComplianceFrameworkEventDto>();
}

public sealed record MultiFrameworkComplianceResponse
{
    public DateTimeOffset EvaluatedAtUtc { get; init; }
    public double AverageScorePercent { get; init; }
    public IReadOnlyList<ComplianceFrameworkReportDto> Frameworks { get; init; } = Array.Empty<ComplianceFrameworkReportDto>();
}
