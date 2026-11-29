// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Trust.Security.Core.Interfaces.Logging;

namespace Tum.Siem.Infrastructure.Audit;

/// <summary>
/// ECDSA P-256 key kept in a PKCS#8 file (created on first start, owner-only permissions on Unix).
/// ponytail: software custody; the file is as safe as the host. An HSM / PKCS#11 / KMS custodian implements
/// IKeyCustody the same way and replaces this registration.
/// </summary>
public sealed class SoftwareKeyCustody : IKeyCustody, IDisposable
{
    private readonly ECDsa _key;

    public SoftwareKeyCustody(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);
        _key = ECDsa.Create();
        if (File.Exists(keyPath))
        {
            _key.ImportPkcs8PrivateKey(File.ReadAllBytes(keyPath), out _);
            if (_key.KeySize != 256)
            {
                throw new CryptographicException($"{keyPath} is not a P-256 key.");
            }
        }
        else
        {
            _key.GenerateKey(ECCurve.NamedCurves.nistP256);
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(keyPath))!);
            // CreateNew: never overwrite a key another process just wrote.
            using var file = new FileStream(keyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(keyPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            file.Write(_key.ExportPkcs8PrivateKey());
        }

        PublicKeySpki = _key.ExportSubjectPublicKeyInfo();
        KeyId = Convert.ToHexString(SHA256.HashData(PublicKeySpki))[..16].ToLowerInvariant();
    }

    public string KeyId { get; }
    public string Algorithm => "ECDSA-P256-SHA256";
    public string Backend => "software-file";
    public byte[] PublicKeySpki { get; }

    public byte[] Sign(byte[] data) => _key.SignData(data, HashAlgorithmName.SHA256);

    public bool Verify(byte[] data, byte[] signature) => _key.VerifyData(data, signature, HashAlgorithmName.SHA256);

    public void Dispose() => _key.Dispose();
}

/// <summary>Reads the ledger head (verifying the chain) and signs it with the custody key.</summary>
public sealed class LedgerCheckpointService : ILedgerCheckpointService
{
    private readonly ITamperProofLogStorage _ledger;
    private readonly IKeyCustody _custody;
    private readonly TimeProvider _time;

    public LedgerCheckpointService(ITamperProofLogStorage ledger, IKeyCustody custody, TimeProvider? timeProvider = null)
    {
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _custody = custody ?? throw new ArgumentNullException(nameof(custody));
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<SignedLedgerCheckpoint> CreateAsync(CancellationToken cancellationToken = default)
    {
        var snapshot = await _ledger.VerifyChainWithRecentEntriesAsync(1, cancellationToken).ConfigureAwait(false);
        var head = snapshot.RecentEntries.Count == 0 ? null : snapshot.RecentEntries[^1];
        var unsigned = new SignedLedgerCheckpoint
        {
            TotalEntryCount = snapshot.TotalEntryCount ?? (head == null ? 0 : null),
            LatestEntryHash = head?.TamperProofHash ?? string.Empty,
            LatestMerkleRoot = head?.MerkleRoot ?? string.Empty,
            LatestEntryUtc = head?.TimestampUtc,
            ChainIntact = snapshot.ChainIntact,
            SignedAtUtc = _time.GetUtcNow(),
            KeyId = _custody.KeyId,
            Algorithm = _custody.Algorithm,
            KeyBackend = _custody.Backend,
            PublicKeySpkiBase64 = Convert.ToBase64String(_custody.PublicKeySpki)
        };

        return unsigned with { SignatureBase64 = Convert.ToBase64String(_custody.Sign(Encoding.UTF8.GetBytes(unsigned.CanonicalPayload()))) };
    }

    public bool Verify(SignedLedgerCheckpoint checkpoint)
    {
        ArgumentNullException.ThrowIfNull(checkpoint);
        if (checkpoint.KeyId != _custody.KeyId || checkpoint.Algorithm != _custody.Algorithm)
        {
            return false;
        }

        try
        {
            return _custody.Verify(Encoding.UTF8.GetBytes(checkpoint.CanonicalPayload()), Convert.FromBase64String(checkpoint.SignatureBase64));
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
