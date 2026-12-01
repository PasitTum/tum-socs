// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace Tum.Siem.Infrastructure.Operations.Syslog;

/// <summary>
/// The syslog mTLS trust material: client CA roots and, optionally, their CRLs. Both files are re-read when they change
/// (checked at most once a second), so a CA rotation or a new CRL takes effect without a restart. With a CRL configured,
/// revocation is fail-closed: a client is rejected when its issuer has no CRL, the CRL is past nextUpdate, or the serial
/// is listed. A file that stops parsing or verifying rejects every client until a good one replaces it.
/// </summary>
public sealed class ClientCertificateTrust
{
    /// <summary>One consistent view of the trust files, used for a whole handshake.</summary>
    public sealed record Snapshot(X509Certificate2Collection Roots, IReadOnlyDictionary<string, Crl>? Crls, string? Failure)
    {
        /// <summary>Revocation decision for a leaf whose chain to <see cref="Roots"/> already built.</summary>
        public bool IsAllowed(X509Certificate2 leaf, DateTimeOffset now, out string reason)
        {
            if (Failure != null)
            {
                reason = Failure;
                return false;
            }

            if (Crls == null)
            {
                reason = "no CRL configured";
                return true;
            }

            if (!Crls.TryGetValue(Convert.ToHexString(leaf.IssuerName.RawData), out var crl))
            {
                reason = $"no CRL for issuer '{leaf.Issuer}'";
                return false;
            }

            if (crl.NextUpdate is { } next && now > next)
            {
                reason = $"CRL for '{leaf.Issuer}' expired at {next:O}";
                return false;
            }

            if (crl.RevokedSerials.Contains(NormalizeSerial(leaf.SerialNumber)))
            {
                reason = $"certificate {leaf.SerialNumber} is revoked";
                return false;
            }

            reason = "not revoked";
            return true;
        }
    }

    /// <summary>A parsed CRL whose signature verified against one of the configured roots.</summary>
    public sealed record Crl(string IssuerHex, DateTimeOffset ThisUpdate, DateTimeOffset? NextUpdate, IReadOnlySet<string> RevokedSerials);

    private readonly string _caPath;
    private readonly string? _crlPath;
    private readonly ILogger _logger;
    private readonly object _gate = new();
    private Snapshot _current;
    private (DateTime Ca, DateTime Crl) _stamps;
    private long _lastCheckTicks;

    /// <summary>Loads the files now; throws on a missing or invalid file, so start-up fails loudly.</summary>
    public ClientCertificateTrust(string caPath, string? crlPath, ILogger logger)
    {
        _caPath = caPath;
        _crlPath = string.IsNullOrWhiteSpace(crlPath) ? null : crlPath;
        _logger = logger;
        _stamps = Stamps();
        _current = Load(_caPath, _crlPath);
        _lastCheckTicks = Environment.TickCount64;
    }

    /// <summary>The current trust view, re-reading the files first if they changed.</summary>
    public Snapshot Current()
    {
        long now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _lastCheckTicks) < 1000)
        {
            return Volatile.Read(ref _current);
        }

        lock (_gate)
        {
            _lastCheckTicks = now;
            var stamps = Stamps();
            if (stamps != _stamps)
            {
                _stamps = stamps;
                try
                {
                    _current = Load(_caPath, _crlPath);
                    _logger.LogInformation("Syslog client trust reloaded ({Roots} CA certificate(s), {Crls} CRL(s)).", _current.Roots.Count, _current.Crls?.Count ?? 0);
                }
                catch (Exception ex) when (ex is IOException or CryptographicException or AsnContentException or InvalidOperationException)
                {
                    _current = _current with { Failure = $"client trust files invalid: {ex.Message}" };
                    _logger.LogError("Syslog client trust reload failed; rejecting every TLS client until fixed: {Reason}", ex.Message);
                }
            }

            return _current;
        }
    }

    private (DateTime, DateTime) Stamps()
        => (File.GetLastWriteTimeUtc(_caPath), _crlPath == null ? default : File.GetLastWriteTimeUtc(_crlPath));

    private static Snapshot Load(string caPath, string? crlPath)
    {
        if (!File.Exists(caPath))
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCaPath does not point to an existing CA file.");
        }

        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(caPath);
        if (roots.Count == 0)
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCaPath contains no certificates.");
        }

        if (crlPath == null)
        {
            return new Snapshot(roots, null, null);
        }

        if (!File.Exists(crlPath))
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCrlPath does not point to an existing CRL file.");
        }

        var crls = new Dictionary<string, Crl>(StringComparer.Ordinal);
        foreach (byte[] der in ReadCrlFile(crlPath))
        {
            var crl = ParseAndVerify(der, roots);
            if (!crls.TryGetValue(crl.IssuerHex, out var existing) || crl.ThisUpdate > existing.ThisUpdate)
            {
                crls[crl.IssuerHex] = crl;   // newest CRL per issuer
            }
        }

        if (crls.Count == 0)
        {
            throw new InvalidOperationException("Siem:Syslog:TlsClientCrlPath contains no CRLs.");
        }

        return new Snapshot(roots, crls, null);
    }

    /// <summary>PEM ("X509 CRL" blocks, any number) or a single DER CRL.</summary>
    private static IEnumerable<byte[]> ReadCrlFile(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        string text = System.Text.Encoding.ASCII.GetString(bytes);
        if (!text.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            return new[] { bytes };
        }

        var result = new List<byte[]>();
        ReadOnlySpan<char> rest = text;
        while (PemEncoding.TryFind(rest, out PemFields fields))
        {
            if (rest[fields.Label].SequenceEqual("X509 CRL"))
            {
                result.Add(Convert.FromBase64String(rest[fields.Base64Data].ToString()));
            }

            rest = rest[fields.Location.End..];
        }

        return result;
    }

    /// <summary>Parses an RFC 5280 CertificateList and verifies its signature with the issuing root.</summary>
    public static Crl ParseAndVerify(byte[] der, X509Certificate2Collection roots)
    {
        var outer = new AsnReader(der, AsnEncodingRules.DER);
        var certList = outer.ReadSequence();
        outer.ThrowIfNotEmpty();
        ReadOnlyMemory<byte> tbsRaw = certList.ReadEncodedValue();
        string signatureOid = certList.ReadSequence().ReadObjectIdentifier();
        byte[] signature = certList.ReadBitString(out _);
        certList.ThrowIfNotEmpty();

        var tbs = new AsnReader(tbsRaw, AsnEncodingRules.DER).ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
        {
            tbs.ReadInteger();   // version v2
        }

        if (tbs.ReadSequence().ReadObjectIdentifier() != signatureOid)
        {
            throw new CryptographicException("CRL signature algorithm mismatch between tbsCertList and the outer signature.");
        }

        byte[] issuer = tbs.ReadEncodedValue().ToArray();
        DateTimeOffset thisUpdate = ReadTime(tbs);
        DateTimeOffset? nextUpdate = tbs.HasData && IsTime(tbs.PeekTag()) ? ReadTime(tbs) : null;
        var revoked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var entries = tbs.ReadSequence();
            while (entries.HasData)
            {
                revoked.Add(NormalizeSerial(Convert.ToHexString(entries.ReadSequence().ReadIntegerBytes().Span)));
            }
        }

        var ca = roots.FirstOrDefault(r => r.SubjectName.RawData.AsSpan().SequenceEqual(issuer))
            ?? throw new CryptographicException("CRL issuer is not one of the configured client CA certificates.");
        if (!VerifySignature(ca, signatureOid, tbsRaw.Span, signature))
        {
            throw new CryptographicException($"CRL signature does not verify with '{ca.Subject}'.");
        }

        return new Crl(Convert.ToHexString(issuer), thisUpdate, nextUpdate, revoked);
    }

    private static bool IsTime(Asn1Tag tag) => tag.HasSameClassAndValue(Asn1Tag.UtcTime) || tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

    private static DateTimeOffset ReadTime(AsnReader reader)
        => reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime) ? reader.ReadUtcTime() : reader.ReadGeneralizedTime();

    private static bool VerifySignature(X509Certificate2 ca, string oid, ReadOnlySpan<byte> data, byte[] signature)
    {
        (HashAlgorithmName hash, bool ecdsa) = oid switch
        {
            "1.2.840.113549.1.1.11" => (HashAlgorithmName.SHA256, false),
            "1.2.840.113549.1.1.12" => (HashAlgorithmName.SHA384, false),
            "1.2.840.113549.1.1.13" => (HashAlgorithmName.SHA512, false),
            "1.2.840.10045.4.3.2" => (HashAlgorithmName.SHA256, true),
            "1.2.840.10045.4.3.3" => (HashAlgorithmName.SHA384, true),
            "1.2.840.10045.4.3.4" => (HashAlgorithmName.SHA512, true),
            _ => throw new CryptographicException($"Unsupported CRL signature algorithm {oid} (use RSA PKCS#1 or ECDSA with SHA-256/384/512).")
        };

        if (ecdsa)
        {
            using var key = ca.GetECDsaPublicKey() ?? throw new CryptographicException("CRL is ECDSA-signed but the CA key is not ECDSA.");
            return key.VerifyData(data, signature, hash, DSASignatureFormat.Rfc3279DerSequence);
        }

        using var rsa = ca.GetRSAPublicKey() ?? throw new CryptographicException("CRL is RSA-signed but the CA key is not RSA.");
        return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
    }

    /// <summary>Big-endian hex without leading zero digits, so "00A1" (DER sign byte) and "A1" compare equal.</summary>
    private static string NormalizeSerial(string hex) => hex.TrimStart('0').ToUpperInvariant();
}
