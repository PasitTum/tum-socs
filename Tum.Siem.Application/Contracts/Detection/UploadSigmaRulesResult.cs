// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Generic;

namespace Tum.Siem.Application.Contracts.Detection;

/// <summary>
/// Summary of a single imported rule from an uploaded rule file.
/// </summary>
public sealed record SigmaRuleImportedItemDto
{
    public string SourceFile { get; init; } = string.Empty;
    public string RuleId { get; init; } = string.Empty;
    public string Title { get; init; } = string.Empty;
    public string Level { get; init; } = string.Empty;
}

/// <summary>
/// Per-file or per-rule error encountered during rule file upload.
/// </summary>
public sealed record SigmaRuleImportErrorDto
{
    public string SourceFile { get; init; } = string.Empty;
    public string Error { get; init; } = string.Empty;
}

/// <summary>
/// Aggregated result returned when uploading one or more rule configuration files (.yml, .yaml, .json, .zip).
/// </summary>
public sealed record UploadSigmaRulesResponse
{
    public int ImportedCount { get; init; }
    public int FailedCount { get; init; }
    public int ActiveRuleCount { get; init; }
    public IReadOnlyList<SigmaRuleImportedItemDto> Imported { get; init; } = Array.Empty<SigmaRuleImportedItemDto>();
    public IReadOnlyList<SigmaRuleImportErrorDto> Errors { get; init; } = Array.Empty<SigmaRuleImportErrorDto>();
}
