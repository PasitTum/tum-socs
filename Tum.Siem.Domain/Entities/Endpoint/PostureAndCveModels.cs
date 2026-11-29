// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Entities.Endpoint;

/// <summary>
/// Standardized evaluation statuses for Security Configuration Assessment (SCA) baseline controls.
/// </summary>
public static class ScaControlStatus
{
    public const string Pass = "Pass";
    public const string Warning = "Warning";
    public const string Fail = "Fail";
}

/// <summary>
/// Result of evaluating a single runtime Security Configuration Assessment (SCA) control.
/// </summary>
public sealed record ScaControlResult
{
    public string ControlId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string StandardReference { get; init; } = string.Empty;
    public string Status { get; init; } = ScaControlStatus.Fail;
    public string Evidence { get; init; } = string.Empty;
    public string Remediation { get; init; } = string.Empty;
}

/// <summary>
/// Aggregated Security Configuration Assessment (SCA) report evaluated against live runtime configuration and filesystem state.
/// </summary>
public sealed record ScaBaselineReport
{
    public DateTimeOffset EvaluatedAtUtc { get; init; }
    public string Hostname { get; init; } = string.Empty;
    public string OsDescription { get; init; } = string.Empty;
    public string Environment { get; init; } = string.Empty;
    public int TotalControls { get; init; }
    public int PassedCount { get; init; }
    public int WarningCount { get; init; }
    public int FailedCount { get; init; }
    public double ComplianceScorePercent { get; init; }
    public string OverallStatus { get; init; } = ScaControlStatus.Fail;
    public IReadOnlyList<ScaControlResult> Controls { get; init; } = Array.Empty<ScaControlResult>();
}

/// <summary>
/// Package coordinate submitted for OSV.dev vulnerability correlation.
/// </summary>
public sealed record PackageCoordinate
{
    public string Ecosystem { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
}

/// <summary>
/// Request payload for batch CVE correlation against OSV.dev.
/// </summary>
public sealed record CveScanRequest
{
    public List<PackageCoordinate> Packages { get; init; } = new();
}

/// <summary>
/// Vulnerability record returned by OSV.dev for a queried package coordinate.
/// </summary>
public sealed record CveVulnerabilityMatch
{
    public string Id { get; init; } = string.Empty;
    public IReadOnlyList<string> Aliases { get; init; } = Array.Empty<string>();
    public string Summary { get; init; } = string.Empty;
    public string Severity { get; init; } = "UNKNOWN";
    public string? CvssScore { get; init; }
    public DateTimeOffset? PublishedUtc { get; init; }
    public DateTimeOffset? ModifiedUtc { get; init; }
    public string ReferenceUrl { get; init; } = string.Empty;
}

/// <summary>
/// Correlated OSV.dev vulnerability findings for a single package coordinate.
/// </summary>
public sealed record PackageCveResult
{
    public string Ecosystem { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public int VulnerabilityCount { get; init; }
    public IReadOnlyList<CveVulnerabilityMatch> Vulnerabilities { get; init; } = Array.Empty<CveVulnerabilityMatch>();
}

/// <summary>
/// Aggregated CVE correlation scan response from OSV.dev.
/// </summary>
public sealed record CveScanResponse
{
    public DateTimeOffset ScannedAtUtc { get; init; }
    public string DataSource { get; init; } = string.Empty;
    public int TotalPackagesScanned { get; init; }
    public int VulnerablePackagesCount { get; init; }
    public int TotalVulnerabilitiesFound { get; init; }
    public IReadOnlyList<PackageCveResult> Results { get; init; } = Array.Empty<PackageCveResult>();
}

/// <summary>
/// Raised when a CVE scan request violates schema or batch-size bounds.
/// </summary>
public sealed class CveScanValidationException : Exception
{
    public CveScanValidationException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Raised when the upstream OSV.dev batch API is unreachable, times out, or returns an invalid/error response.
/// Fails closed with HTTP 503 and explicit error code rather than fabricating empty results.
/// </summary>
public sealed class OsvUpstreamUnavailableException : Exception
{
    public string ErrorCode { get; }
    public int StatusCode { get; }

    public OsvUpstreamUnavailableException(
        string message,
        Exception? innerException = null,
        string errorCode = "OSV_UNAVAILABLE",
        int statusCode = 503)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
        StatusCode = statusCode;
    }
}
