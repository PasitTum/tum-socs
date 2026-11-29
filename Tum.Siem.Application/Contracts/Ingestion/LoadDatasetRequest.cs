// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Ingestion;

public sealed record LoadDatasetRequest
{
    /// <summary>
    /// Identifier of the dataset to load ('all', 'ssh_bruteforce', 'web_cve_exploits', 'pdpa_ecommerce', 'ransomware_canary').
    /// </summary>
    public string DatasetId { get; init; } = "all";

    /// <summary>
    /// Max records to ingest.
    /// </summary>
    public int Limit { get; init; } = 50;
}
