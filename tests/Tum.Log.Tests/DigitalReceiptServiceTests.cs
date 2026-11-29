// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using Xunit;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Infrastructure.Audit;

namespace Tum.Trust.Security.Tests;

public class DigitalReceiptServiceTests
{
    private static readonly byte[] TestHmacKey =
        SHA256.HashData(Encoding.UTF8.GetBytes("unit-test-receipt-hmac-key-32-bytes"));

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "receipts_test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public async Task RecordReceiptAsync_ChainsMerkleLeafAndPersistsEntry()
    {
        string dir = CreateTempDir();
        try
        {
            var service = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);
            var unsigned = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-BKK-2026-001",
                TransactionRef = "TXN-ETAX-987654",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                FiscalAmountThb = 15990.50m,
                SignatureHex = string.Empty,
                SignatureAlgorithm = "HMAC-SHA256"
            };
            var request = unsigned with { SignatureHex = service.ComputeSignatureHex(unsigned) };

            var entry = await service.RecordReceiptAsync(request);

            Assert.NotNull(entry);
            Assert.Equal("REC-BKK-2026-001", entry.ReceiptId);
            Assert.Equal("TXN-ETAX-987654", entry.TransactionRef);
            Assert.Equal("HMAC-SHA256", entry.SignatureAlgorithm);
            Assert.False(string.IsNullOrWhiteSpace(entry.LeafHash));
            Assert.Equal("0000000000000000000000000000000000000000000000000000000000000000", entry.PreviousHash);
            Assert.Equal(1, service.GetLedgerCount());
            Assert.Equal(entry.LeafHash, service.GetCurrentMerkleRoot());
            Assert.True(File.Exists(Path.Combine(dir, "digital_receipts.jsonl")));
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task RecordReceiptAsync_PersistsAcrossInstanceRecreation()
    {
        string dir = CreateTempDir();
        try
        {
            var service1 = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);

            var r1Unsigned = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-PERSIST-001",
                TransactionRef = "TXN-1001",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                FiscalAmountThb = 100.00m,
                SignatureHex = string.Empty
            };
            var r1 = await service1.RecordReceiptAsync(r1Unsigned with { SignatureHex = service1.ComputeSignatureHex(r1Unsigned) });

            var r2Unsigned = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-PERSIST-002",
                TransactionRef = "TXN-1002",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                FiscalAmountThb = 200.00m,
                SignatureHex = string.Empty
            };
            var r2 = await service1.RecordReceiptAsync(r2Unsigned with { SignatureHex = service1.ComputeSignatureHex(r2Unsigned) });

            string expectedRoot = service1.GetCurrentMerkleRoot();

            // Recreate service instance from disk
            var service2 = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);

            Assert.Equal(2, service2.GetLedgerCount());
            Assert.Equal(expectedRoot, service2.GetCurrentMerkleRoot());
            Assert.Equal(r1.LeafHash, (await service2.GetReceiptAsync("REC-PERSIST-001"))?.LeafHash);
            Assert.Equal(r2.LeafHash, (await service2.GetReceiptAsync("REC-PERSIST-002"))?.LeafHash);

            var verify = await service2.VerifyReceiptAsync(new ReceiptVerificationRequest
            {
                ReceiptId = "REC-PERSIST-002",
                ExpectedPayloadHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            });

            Assert.True(verify.IsValid);
            Assert.True(verify.IsTamperProof);
            Assert.True(verify.IsMerkleChained);
            Assert.Equal(expectedRoot, verify.MerkleRootHash);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task RecordReceiptAsync_FailsClosed_On_InvalidSignature_Or_UnsupportedAlgorithm()
    {
        string dir = CreateTempDir();
        try
        {
            var service = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);

            var forged = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-FORGED-001",
                TransactionRef = "TXN-FORGED",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                FiscalAmountThb = 500.00m,
                SignatureHex = "0000000000000000000000000000000000000000000000000000000000000000",
                SignatureAlgorithm = "HMAC-SHA256"
            };

            await Assert.ThrowsAsync<CryptographicException>(() => service.RecordReceiptAsync(forged));

            var fakePqc = forged with { SignatureAlgorithm = "NIST_FIPS_204_ML_DSA_87" };
            await Assert.ThrowsAsync<NotSupportedException>(() => service.RecordReceiptAsync(fakePqc));

            Assert.Equal(0, service.GetLedgerCount());
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task VerifyReceiptAsync_SucceedsForAuthenticPayload()
    {
        string dir = CreateTempDir();
        try
        {
            var service = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);
            var unsigned = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-BKK-2026-002",
                TransactionRef = "TXN-ETAX-987655",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
                FiscalAmountThb = 2500.00m,
                SignatureHex = string.Empty,
                SignatureAlgorithm = "HMAC-SHA256"
            };

            await service.RecordReceiptAsync(unsigned with { SignatureHex = service.ComputeSignatureHex(unsigned) });

            var result = await service.VerifyReceiptAsync(new ReceiptVerificationRequest
            {
                ReceiptId = "REC-BKK-2026-002",
                ExpectedPayloadHash = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
            });

            Assert.NotNull(result);
            Assert.True(result.IsValid);
            Assert.True(result.IsMerkleChained);
            Assert.True(result.IsTamperProof);
            Assert.Equal("HMAC-SHA256", result.SignatureAlgorithm);
            Assert.NotNull(result.AuditProofHex);
            Assert.Contains("authentic", result.StatusMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task VerifyReceiptAsync_DetectsTamperedPayload()
    {
        string dir = CreateTempDir();
        try
        {
            var service = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);
            var unsigned = new ReceiptSubmissionRequest
            {
                ReceiptId = "REC-BKK-2026-003",
                TransactionRef = "TXN-ETAX-987656",
                IssuerDid = "did:tum:tax:revenue-th",
                PayloadHash = "original-genuine-payload-hash-value-001",
                FiscalAmountThb = 999.00m,
                SignatureHex = string.Empty,
                SignatureAlgorithm = "HMAC-SHA256"
            };

            await service.RecordReceiptAsync(unsigned with { SignatureHex = service.ComputeSignatureHex(unsigned) });

            var result = await service.VerifyReceiptAsync(new ReceiptVerificationRequest
            {
                ReceiptId = "REC-BKK-2026-003",
                ExpectedPayloadHash = "forged-tampered-payload-hash-value-002"
            });

            Assert.NotNull(result);
            Assert.False(result.IsValid);
            Assert.False(result.IsTamperProof);
            Assert.Contains("verification failed", result.StatusMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public async Task VerifyReceiptAsync_ReturnsFalseForUnknownReceipt()
    {
        string dir = CreateTempDir();
        try
        {
            var service = DigitalReceiptService.CreateForDirectory(dir, TestHmacKey);
            var verifyRequest = new ReceiptVerificationRequest
            {
                ReceiptId = "NON-EXISTENT-RECEIPT",
                ExpectedPayloadHash = "some-hash"
            };

            var result = await service.VerifyReceiptAsync(verifyRequest);

            Assert.NotNull(result);
            Assert.False(result.IsValid);
            Assert.False(result.IsMerkleChained);
            Assert.Contains("not found", result.StatusMessage, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }
}
