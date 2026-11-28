// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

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
