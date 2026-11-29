// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;

namespace Tum.Siem.Domain.Entities.Operations;

public static class CloudConnectorIds
{
    public const string Docker = "docker";
    public const string GitHubAudit = "github-audit";
    public const string MicrosoftGraph = "ms-graph-security";
    public const string AwsCloudTrail = "aws-cloudtrail";
    public const string GcpLogging = "gcp-logging";

    public static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase)
    {
        Docker,
        GitHubAudit,
        MicrosoftGraph,
        AwsCloudTrail,
        GcpLogging
    };
}

public sealed record CloudConnectorDto
{
    public string ConnectorId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Category { get; init; } = "Cloud";
    public string Description { get; init; } = string.Empty;
    public bool Enabled { get; init; }
    public string EndpointUrl { get; init; } = string.Empty;
    public string TargetScope { get; init; } = string.Empty;
    public bool HasAccessToken { get; init; }
    public string? AccessTokenMasked { get; init; }
    public string Status { get; init; } = "NotConfigured"; // NotConfigured | Connected | Unavailable
    public string? LastStatusMessage { get; init; }
    public DateTimeOffset? LastSyncUtc { get; init; }
    public int LastSyncedEventsCount { get; init; }
    public DateTimeOffset? UpdatedAtUtc { get; init; }
}

public sealed record UpdateCloudConnectorRequest
{
    public bool Enabled { get; init; }
    public string? EndpointUrl { get; init; }
    public string? TargetScope { get; init; }
    public string? AccessToken { get; init; }
    public bool ClearAccessToken { get; init; }
}

public sealed record CloudConnectorSyncResult
{
    public bool Success { get; init; }
    public string ConnectorId { get; init; } = string.Empty;
    public int StatusCode { get; init; }
    public int EventsIngested { get; init; }
    public long LatencyMs { get; init; }
    public string Message { get; init; } = string.Empty;
    public DateTimeOffset CheckedAtUtc { get; init; }
    public IReadOnlyList<string> SampleItems { get; init; } = Array.Empty<string>();
}
