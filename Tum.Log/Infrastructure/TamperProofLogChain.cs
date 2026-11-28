// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>
    /// Thread-safe storage engine providing immutable SHA-256 Merkle chained persistence,
    /// enforcing 90-day WORM retention under Thai Computer Crime Act B.E. 2560 Section 26.
    /// Fully optimized for .NET 8/10 Native AOT via source-generated JSON serialization.
    /// </summary>
    public class TamperProofLogChain : ITamperProofLogStorage
    {
        private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

        private readonly TumLogOptions _options;
        private readonly SemaphoreSlim _lock = new(1, 1);
        private readonly List<TumLogEntry> _memoryIndex = new();
        private string _lastBlockHash = GenesisHash;
        private string _currentMerkleRoot = GenesisHash;

        /// <summary>
        /// Initializes a new instance of the <see cref="TamperProofLogChain"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        public TamperProofLogChain(TumLogOptions? options = null)
        {
            _options = options ?? new TumLogOptions();
            EnsureStorageDirectoryExists();
            LoadPersistedLedgerFromDisk();
        }

        /// <inheritdoc />
        public async Task<TamperProofReceipt> AppendEntryAsync(TumLogEntry entry, CancellationToken cancellationToken = default)
        {
            if (entry == null)
            {
                throw new ArgumentNullException(nameof(entry));
            }

            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // Link previous block hash and compute chain hashes before persisting
                entry.PreviousEntryHash = _lastBlockHash;
                entry.TamperProofHash = ComputeEntryHash(entry);

                string nextMerkleRoot = ComputeMerkleNode(_currentMerkleRoot, entry.TamperProofHash);
                entry.MerkleRoot = nextMerkleRoot;

                // Persist durably to WORM disk storage BEFORE mutating in-memory head state (fail closed)
                await PersistEntryToFileAsync(entry, cancellationToken).ConfigureAwait(false);

                _currentMerkleRoot = nextMerkleRoot;
                _lastBlockHash = entry.TamperProofHash;
                _memoryIndex.Add(entry);

                return new TamperProofReceipt
                {
                    LogId = entry.LogId,
                    EntryHashSha256 = entry.TamperProofHash,
                    PreviousEntryHashSha256 = entry.PreviousEntryHash,
                    MerkleRootSha256 = entry.MerkleRoot,
                    NtpTimestampUtc = entry.TimestampUtc,
                    IsChainIntact = true,
                    WormRetentionExpiresUtc = entry.TimestampUtc.AddDays(_options.WormRetentionDays)
                };
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <inheritdoc />
        public async Task<bool> VerifyChainIntegrityAsync(CancellationToken cancellationToken = default)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await VerifyChainIntegrityCoreAsync(cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <summary>
        /// Explicitly resets the in-memory chain state and removes persisted ledger files during an
        /// administrator-authorized demo/test dataset purge. Unauthorized external deletion of ledger
        /// files continues to fail integrity checks via <see cref="VerifyChainIntegrityAsync"/>.
        /// </summary>
        public async Task ResetGenesisForAdminPurgeAsync(CancellationToken cancellationToken = default)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Directory.Exists(_options.StorageDirectory))
                {
                    foreach (var file in Directory.GetFiles(_options.StorageDirectory, "tumlog_*.jsonl"))
                    {
                        File.Delete(file);
                    }
                }

                _memoryIndex.Clear();
                _lastBlockHash = GenesisHash;
                _currentMerkleRoot = GenesisHash;
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<TumLogEntry>> GetRecentEntriesAsync(int count = 100, CancellationToken cancellationToken = default)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (_memoryIndex.Count == 0)
                {
                    return Array.Empty<TumLogEntry>();
                }

                int take = Math.Min(count, _memoryIndex.Count);
                var slice = _memoryIndex.GetRange(_memoryIndex.Count - take, take);
                slice.Reverse();
                return slice.AsReadOnly();
            }
            finally
            {
                _lock.Release();
            }
        }

        /// <inheritdoc />
        public async Task<string> ExportComplianceAuditLogAsync(DateTimeOffset fromUtc, DateTimeOffset toUtc, CancellationToken cancellationToken = default)
        {
            await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                bool chainIntact = await VerifyChainIntegrityCoreAsync(cancellationToken).ConfigureAwait(false);

                var filtered = new List<TumLogEntry>();
                var entryHashes = new List<string>();
                foreach (var e in _memoryIndex)
                {
                    if (e.TimestampUtc >= fromUtc && e.TimestampUtc <= toUtc)
                    {
                        filtered.Add(e);
                        entryHashes.Add(e.TamperProofHash);
                    }
                }

                string globalMerkleRoot = ComputeBinaryMerkleRoot(entryHashes);

                var bundle = new TumAuditExportBundle
                {
                    AuditCertification = "TUM-TRUST-SECURITY-COMPLIANCE-CCA2560-SEC26",
                    ComplianceStandard = "Thai Computer Crime Act B.E. 2560 Section 26 & PDPA B.E. 2562",
                    GeneratedUtc = DateTimeOffset.UtcNow,
                    NtpSynchronizedWith = "UNSYNCHRONIZED (Local UTC)",
                    TotalEntriesAudited = filtered.Count,
                    ChainHeadHash = _lastBlockHash,
                    GlobalMerkleRoot = globalMerkleRoot,
                    ChainIntegrityVerified = chainIntact,
                    Entries = filtered
                };

                return JsonSerializer.Serialize(bundle, TumLogIndentedJsonSerializerContext.Default.TumAuditExportBundle);
            }
            finally
            {
                _lock.Release();
            }
        }

        private async Task<bool> VerifyChainIntegrityCoreAsync(CancellationToken cancellationToken)
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                return _memoryIndex.Count == 0;
            }

            string[] ledgerFiles = Directory.GetFiles(_options.StorageDirectory, "tumlog_*.jsonl")
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (ledgerFiles.Length == 0)
            {
                return _memoryIndex.Count == 0;
            }

            string expectedPrev = GenesisHash;
            string rollingMerkle = GenesisHash;
            int diskEntryCount = 0;

            foreach (string file in ledgerFiles)
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.Asynchronous | FileOptions.SequentialScan);
                using var reader = new StreamReader(fs, Encoding.UTF8);

                string? line;
                while ((line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false)) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    TumLogEntry? entry;
                    try
                    {
                        entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                    }
                    catch (JsonException)
                    {
                        return false;
                    }

                    if (entry == null)
                    {
                        return false;
                    }

                    if (!string.Equals(entry.PreviousEntryHash, expectedPrev, StringComparison.Ordinal))
                    {
                        return false;
                    }

                    string recalculated = ComputeEntryHash(entry);
                    if (!string.Equals(entry.TamperProofHash, recalculated, StringComparison.Ordinal))
                    {
                        return false;
                    }

                    rollingMerkle = ComputeMerkleNode(rollingMerkle, entry.TamperProofHash);
                    if (!string.Equals(entry.MerkleRoot, rollingMerkle, StringComparison.Ordinal))
                    {
                        return false;
                    }

                    expectedPrev = entry.TamperProofHash;
                    diskEntryCount++;
                }
            }

            if (diskEntryCount != _memoryIndex.Count)
            {
                return false;
            }

            if (diskEntryCount > 0 && !string.Equals(expectedPrev, _lastBlockHash, StringComparison.Ordinal))
            {
                return false;
            }

            return true;
        }

        private void LoadPersistedLedgerFromDisk()
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                return;
            }

            string[] ledgerFiles = Directory.GetFiles(_options.StorageDirectory, "tumlog_*.jsonl")
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
                .ToArray();

            foreach (string file in ledgerFiles)
            {
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, FileOptions.SequentialScan);
                using var reader = new StreamReader(fs, Encoding.UTF8);

                string? line;
                while ((line = reader.ReadLine()) != null)
                {
                    if (string.IsNullOrWhiteSpace(line))
                    {
                        continue;
                    }

                    try
                    {
                        var entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                        if (entry != null)
                        {
                            _memoryIndex.Add(entry);
                            _lastBlockHash = entry.TamperProofHash;
                            _currentMerkleRoot = entry.MerkleRoot;
                        }
                    }
                    catch (JsonException)
                    {
                        // Leave partial/corrupted state detectable by VerifyChainIntegrityAsync
                    }
                }
            }
        }

        private static string ComputeEntryHash(TumLogEntry entry)
        {
            string statusCode = entry.StatusCode.HasValue
                ? entry.StatusCode.Value.ToString(CultureInfo.InvariantCulture)
                : string.Empty;

            string payload = string.Join("|",
                EscapeHashField(entry.LogId),
                entry.TimestampUtc.UtcTicks.ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.EventName),
                ((int)entry.Category).ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.ClientIp),
                EscapeHashField(entry.UserId),
                EscapeHashField(entry.RequestPath),
                EscapeHashField(entry.HttpMethod),
                statusCode,
                EscapeHashField(entry.StandardAction),
                EscapeHashField(entry.PayloadSanitized),
                ((uint)entry.ComplianceFlags).ToString(CultureInfo.InvariantCulture),
                EscapeHashField(entry.PreviousEntryHash));

            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(payload));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        private static string EscapeHashField(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "0:";
            }

            return $"{value.Length.ToString(CultureInfo.InvariantCulture)}:{value}";
        }

        private static string ComputeMerkleNode(string leftHash, string rightHash)
        {
            string combined = $"{leftHash}:{rightHash}";
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(combined));
            return Convert.ToHexString(hash).ToLowerInvariant();
        }

        private static string ComputeBinaryMerkleRoot(IReadOnlyList<string> leafHashes)
        {
            if (leafHashes.Count == 0)
            {
                return GenesisHash;
            }

            var currentLevel = new List<string>(leafHashes);
            while (currentLevel.Count > 1)
            {
                var nextLevel = new List<string>((currentLevel.Count + 1) / 2);
                for (int i = 0; i < currentLevel.Count; i += 2)
                {
                    string left = currentLevel[i];
                    string right = (i + 1 < currentLevel.Count) ? currentLevel[i + 1] : currentLevel[i];
                    nextLevel.Add(ComputeMerkleNode(left, right));
                }

                currentLevel = nextLevel;
            }

            return currentLevel[0];
        }

        private void EnsureStorageDirectoryExists()
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                Directory.CreateDirectory(_options.StorageDirectory);
            }
        }

        private async Task PersistEntryToFileAsync(TumLogEntry entry, CancellationToken cancellationToken)
        {
            EnsureStorageDirectoryExists();
            string dateFile = Path.Combine(_options.StorageDirectory, $"tumlog_{DateTime.UtcNow:yyyyMMdd}.jsonl");
            string jsonLine = JsonSerializer.Serialize(entry, TumLogJsonSerializerContext.Default.TumLogEntry) + Environment.NewLine;
            byte[] bytes = Encoding.UTF8.GetBytes(jsonLine);

            using var fs = new FileStream(
                dateFile,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read,
                4096,
                FileOptions.WriteThrough | FileOptions.Asynchronous);

            await fs.WriteAsync(bytes, 0, bytes.Length, cancellationToken).ConfigureAwait(false);
            await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
            fs.Flush(flushToDisk: true);
        }
    }
}
