// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Application.Contracts.Ingestion;

/// <summary>
/// Outcome of one entry in a batch ingest: a response, or the exception that entry failed with. Both are set when the
/// entry sealed and its evaluation then failed: the entry is in the ledger and must not be appended again on retry.
/// </summary>
public sealed record IngestBatchResult(IngestLogResponse? Response, Exception? Error);
