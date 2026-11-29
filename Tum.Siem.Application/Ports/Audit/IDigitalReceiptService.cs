// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Audit;

namespace Tum.Siem.Application.Ports.Audit;

public interface IDigitalReceiptService
{
    Task<ReceiptLedgerEntry> RecordReceiptAsync(ReceiptSubmissionRequest request, CancellationToken ct = default);
    Task<ReceiptVerificationResponse> VerifyReceiptAsync(ReceiptVerificationRequest request, CancellationToken ct = default);
    Task<ReceiptLedgerEntry?> GetReceiptAsync(string receiptId, CancellationToken ct = default);
    string GetCurrentMerkleRoot();
    int GetLedgerCount();
    /// <summary>Returns merkle root and ledger count in a single synchronized snapshot (no race).</summary>
    (string merkleRoot, int count) GetLedgerSnapshot();
    string ComputeSignatureHex(ReceiptSubmissionRequest request);
}
