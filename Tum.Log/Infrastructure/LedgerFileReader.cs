// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>A byte position in the WORM ledger: just after the last fully consumed line of <see cref="FileName"/>.</summary>
    public sealed record LedgerPosition(string FileName, long Offset);

    /// <summary>Entries read from the ledger and the position to resume from.</summary>
    /// <param name="Entries">Parsed entries in ledger order.</param>
    /// <param name="Next">Position after the last consumed line; unchanged input position if nothing was consumed.</param>
    /// <param name="SkippedLines">Non-empty lines that could not be parsed (corruption is reported by chain verification).</param>
    public sealed record LedgerReadResult(IReadOnlyList<TumLogEntry> Entries, LedgerPosition? Next, int SkippedLines);

    /// <summary>
    /// Reads the append-only <c>tumlog_*.jsonl</c> ledger files from a <see cref="LedgerPosition"/>, so consumers
    /// (columnar replication) can tail the ledger without holding it in memory. Only complete lines are
    /// consumed: a line still being written by the ledger is left for the next read.
    /// </summary>
    public sealed class LedgerFileReader
    {
        public const string FilePattern = "tumlog_*.jsonl";
        private const int ChunkSize = 64 * 1024;

        private readonly string _directory;

        public LedgerFileReader(string directory)
        {
            _directory = directory ?? throw new ArgumentNullException(nameof(directory));
        }

        public async Task<LedgerReadResult> ReadAsync(LedgerPosition? from, int maxEntries, CancellationToken cancellationToken = default)
        {
            if (maxEntries < 1) throw new ArgumentOutOfRangeException(nameof(maxEntries));

            var files = Directory.Exists(_directory)
                ? Directory.GetFiles(_directory, FilePattern)
                    .Select(Path.GetFileName)
                    .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                    .ToList()
                : new List<string?>();

            var entries = new List<TumLogEntry>();
            int skipped = 0;
            LedgerPosition? position = from;

            int index = StartIndex(files, from, out long offset);
            for (; index < files.Count && entries.Count < maxEntries; index++, offset = 0)
            {
                string name = files[index]!;
                var file = await ReadFileAsync(Path.Combine(_directory, name), offset, maxEntries - entries.Count, entries, cancellationToken)
                    .ConfigureAwait(false);
                skipped += file.Skipped;
                position = new LedgerPosition(name, file.NextOffset);

                bool isLastFile = index == files.Count - 1;
                if (!file.ReachedEnd || (file.HasPartialTail && isLastFile))
                {
                    // Batch is full, or the newest file ends mid-write: resume here next time.
                    break;
                }

                // A partial tail in an older file can never be completed (the ledger has moved on),
                // so it is left behind and reading continues with the next file.
            }

            return new LedgerReadResult(entries, position, skipped);
        }

        private int StartIndex(List<string?> files, LedgerPosition? from, out long offset)
        {
            offset = 0;
            if (from == null)
            {
                return 0;
            }

            int exact = files.FindIndex(f => string.Equals(f, from.FileName, StringComparison.OrdinalIgnoreCase));
            if (exact >= 0)
            {
                long length = new FileInfo(Path.Combine(_directory, files[exact]!)).Length;

                // Shorter than the checkpoint: the file was recreated (e.g. after an admin purge), start it over.
                offset = from.Offset <= length ? from.Offset : 0;
                return exact;
            }

            // Checkpointed file is gone (retention/purge): continue with the first later file.
            int later = files.FindIndex(f => string.Compare(f, from.FileName, StringComparison.OrdinalIgnoreCase) > 0);
            return later >= 0 ? later : files.Count;
        }

        private static async Task<(long NextOffset, bool ReachedEnd, bool HasPartialTail, int Skipped)> ReadFileAsync(
            string path,
            long offset,
            int maxEntries,
            List<TumLogEntry> sink,
            CancellationToken cancellationToken)
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                ChunkSize, FileOptions.Asynchronous | FileOptions.SequentialScan);
            fs.Seek(offset, SeekOrigin.Begin);

            var buffer = new byte[ChunkSize];
            var pending = new ArrayBufferWriter<byte>();
            long consumed = offset;
            int added = 0;
            int skipped = 0;

            while (added < maxEntries)
            {
                int read = await fs.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    return (consumed, true, pending.WrittenCount > 0, skipped);
                }

                int lineStart = 0;
                for (int i = 0; i < read && added < maxEntries; i++)
                {
                    if (buffer[i] != (byte)'\n')
                    {
                        continue;
                    }

                    ReadOnlySpan<byte> line;
                    if (pending.WrittenCount > 0)
                    {
                        pending.Write(buffer.AsSpan(lineStart, i - lineStart));
                        line = pending.WrittenSpan;
                    }
                    else
                    {
                        line = buffer.AsSpan(lineStart, i - lineStart);
                    }

                    consumed += line.Length + 1;
                    switch (TryParse(line, out var entry))
                    {
                        case ParseOutcome.Entry:
                            sink.Add(entry!);
                            added++;
                            break;
                        case ParseOutcome.Invalid:
                            skipped++;
                            break;
                    }

                    pending.Clear();
                    lineStart = i + 1;
                }

                if (added >= maxEntries)
                {
                    break;
                }

                pending.Write(buffer.AsSpan(lineStart, read - lineStart));
            }

            return (consumed, false, false, skipped);
        }

        private enum ParseOutcome { Blank, Entry, Invalid }

        private static ParseOutcome TryParse(ReadOnlySpan<byte> line, out TumLogEntry? entry)
        {
            entry = null;
            line = line.TrimEnd((byte)'\r');
            if (line.IsEmpty || line.Trim((byte)' ').IsEmpty)
            {
                return ParseOutcome.Blank;
            }

            try
            {
                entry = JsonSerializer.Deserialize(line, TumLogJsonSerializerContext.Default.TumLogEntry);
                return entry == null ? ParseOutcome.Invalid : ParseOutcome.Entry;
            }
            catch (JsonException)
            {
                return ParseOutcome.Invalid;
            }
        }
    }
}
