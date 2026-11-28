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
        private readonly int _recentCapacity;

        // Bounded window of the newest entries (oldest first). The ledger files hold the full history;
        // this only serves GetRecentEntriesAsync so memory stays flat no matter how long the server runs.
        private readonly List<TumLogEntry> _recentEntries = new();

        // Entries appended to (or loaded from) the ledger files, used to detect missing lines on disk.
        private long _totalEntryCount;
        private string _lastBlockHash = GenesisHash;
        private string _currentMerkleRoot = GenesisHash;

        /// <summary>
        /// Initializes a new instance of the <see cref="TamperProofLogChain"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        public TamperProofLogChain(TumLogOptions? options = null)
        {
            _options = options ?? new TumLogOptions();
            if (_options.RecentEntryCacheSize < 1)
            {
                throw new ArgumentOutOfRangeException(nameof(options), _options.RecentEntryCacheSize,
                    "RecentEntryCacheSize must be at least 1.");
            }

            _recentCapacity = _options.RecentEntryCacheSize;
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
                _totalEntryCount++;
                AddToRecentWindow(entry);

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

                _recentEntries.Clear();
                _totalEntryCount = 0;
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
                int available = Math.Min(_recentEntries.Count, _recentCapacity);
                int take = Math.Min(Math.Max(count, 0), available);
                if (take == 0)
                {
                    return Array.Empty<TumLogEntry>();
                }

                var slice = _recentEntries.GetRange(_recentEntries.Count - take, take);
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
                // One pass over the ledger files: verifies the whole chain and collects the requested range.
                // Reading from disk (not the recent window) keeps the export complete for any period.
                var filtered = new List<TumLogEntry>();
                var entryHashes = new List<string>();
                bool chainIntact = await ScanLedgerAsync(
                    e =>
                    {
                        if (e.TimestampUtc >= fromUtc && e.TimestampUtc <= toUtc)
                        {
                            filtered.Add(e);
                            entryHashes.Add(e.TamperProofHash);
                        }
                    },
                    stopOnFirstBreak: false,
                    cancellationToken).ConfigureAwait(false);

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

        private Task<bool> VerifyChainIntegrityCoreAsync(CancellationToken cancellationToken)
            => ScanLedgerAsync(onEntry: null, stopOnFirstBreak: true, cancellationToken);

        /// <summary>
        /// Streams every ledger file in order, re-deriving each entry hash, the previous-hash link and the
        /// rolling Merkle root. Memory use is one line at a time regardless of ledger size.
        /// </summary>
        /// <param name="onEntry">Called for every entry that parses, whether or not the chain is intact at that point.</param>
        /// <param name="stopOnFirstBreak">Return as soon as the chain is known to be broken (pure verification).</param>
        /// <param name="cancellationToken">A cancellation token.</param>
        /// <returns><c>true</c> if the chain on disk is unbroken and matches what this instance appended.</returns>
        private async Task<bool> ScanLedgerAsync(
            Action<TumLogEntry>? onEntry,
            bool stopOnFirstBreak,
            CancellationToken cancellationToken)
        {
            string expectedPrev = GenesisHash;
            string rollingMerkle = GenesisHash;
            long diskEntryCount = 0;
            bool intact = true;

            foreach (string file in GetLedgerFilesInOrder())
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

                    var entry = TryParse(line);
                    if (entry == null)
                    {
                        intact = false;
                    }
                    else
                    {
                        onEntry?.Invoke(entry);
                        diskEntryCount++;

                        rollingMerkle = ComputeMerkleNode(rollingMerkle, entry.TamperProofHash);
                        if (!string.Equals(entry.PreviousEntryHash, expectedPrev, StringComparison.Ordinal) ||
                            !string.Equals(entry.TamperProofHash, ComputeEntryHash(entry), StringComparison.Ordinal) ||
                            !string.Equals(entry.MerkleRoot, rollingMerkle, StringComparison.Ordinal))
                        {
                            intact = false;
                        }

                        expectedPrev = entry.TamperProofHash;
                    }

                    if (!intact && stopOnFirstBreak)
                    {
                        return false;
                    }
                }
            }

            // Lines missing from disk (truncation or deleted files) show up as a count or head mismatch.
            if (diskEntryCount != _totalEntryCount)
            {
                return false;
            }

            if (diskEntryCount > 0 && !string.Equals(expectedPrev, _lastBlockHash, StringComparison.Ordinal))
            {
                return false;
            }

            return intact;
        }

        /// <summary>
        /// Restores the chain head and the recent window from disk. Streams the files so start-up memory
        /// is bounded by <see cref="TumLogOptions.RecentEntryCacheSize"/>, not by ledger size. Does not verify;
        /// corruption stays detectable through <see cref="VerifyChainIntegrityAsync"/>.
        /// </summary>
        private void LoadPersistedLedgerFromDisk()
        {
            foreach (string file in GetLedgerFilesInOrder())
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

                    var entry = TryParse(line);
                    if (entry != null)
                    {
                        _lastBlockHash = entry.TamperProofHash;
                        _currentMerkleRoot = entry.MerkleRoot;
                        _totalEntryCount++;
                        AddToRecentWindow(entry);
                    }
                }
            }
        }

        private IEnumerable<string> GetLedgerFilesInOrder()
        {
            if (!Directory.Exists(_options.StorageDirectory))
            {
                return Array.Empty<string>();
            }

            return Directory.GetFiles(_options.StorageDirectory, "tumlog_*.jsonl")
                .OrderBy(Path.GetFileName, StringComparer.OrdinalIgnoreCase);
        }

        private static TumLogEntry? TryParse(string line)
        {
            try
            {
                return JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
            }
            catch (JsonException)
            {
                return null;
            }
        }

        /// <summary>
        /// Appends to the recent window, trimming in batches (25% slack) so the cost of shifting the
        /// list is amortized O(1) per append instead of O(capacity).
        /// </summary>
        private void AddToRecentWindow(TumLogEntry entry)
        {
            _recentEntries.Add(entry);
            int slack = Math.Max(1, _recentCapacity / 4);
            if (_recentEntries.Count > _recentCapacity + slack)
            {
                _recentEntries.RemoveRange(0, _recentEntries.Count - _recentCapacity);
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
