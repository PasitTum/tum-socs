// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using DuckDB.NET.Data;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class DuckDbSinkAdapterTests
    {
        [Fact]
        public void GetSchemaDefinitionSql_ReturnsValidDuckDbDDL()
        {
            var options = new DuckDbSinkOptions
            {
                TableName = "edge_security_logs"
            };

            using var adapter = new DuckDbSinkAdapter(options);
            string ddl = adapter.GetSchemaDefinitionSql();

            Assert.Contains("CREATE TABLE IF NOT EXISTS edge_security_logs", ddl);
            Assert.Contains("log_id VARCHAR PRIMARY KEY", ddl);
            Assert.Contains("timestamp TIMESTAMP WITH TIME ZONE", ddl);
            Assert.Contains("tamper_proof_hash VARCHAR(64)", ddl);
        }

        [Fact]
        public void FormatBatchInsertSql_EscapesQuotesAndGeneratesValidSyntax()
        {
            var options = new DuckDbSinkOptions { TableName = "audit_events" };
            using var adapter = new DuckDbSinkAdapter(options);

            var batch = new List<TumLogEntry>
            {
                new TumLogEntry
                {
                    LogId = "log-001",
                    EventName = "QUERY.SQL",
                    Category = LogCategory.AuditTrail,
                    ClientIp = "127.0.0.1",
                    PayloadSanitized = "SELECT * FROM users WHERE name = 'O''Reilly';"
                }
            };

            string sql = adapter.FormatBatchInsertSql(batch);

            Assert.StartsWith("INSERT OR IGNORE INTO audit_events VALUES (", sql);
            Assert.EndsWith(");", sql);
            Assert.Contains("'log-001'", sql);
            Assert.Contains("O''''Reilly", sql);
        }

        [Fact]
        public async Task IngestBatchAsync_ExecutesViaCustomCommandExecutor()
        {
            string? capturedSql = null;
            var options = new DuckDbSinkOptions
            {
                TableName = "telemetry_logs",
                CustomCommandExecutor = (sql, ct) =>
                {
                    capturedSql = sql;
                    return Task.FromResult(1);
                }
            };

            await using var adapter = new DuckDbSinkAdapter(options);
            var batch = new List<TumLogEntry>
            {
                new TumLogEntry
                {
                    LogId = "exec-test-1",
                    EventName = "SYSTEM.BOOT",
                    Category = LogCategory.SystemDiagnostic
                }
            };

            int count = await adapter.IngestBatchAsync(batch);

            Assert.Equal(1, count);
            Assert.NotNull(capturedSql);
            Assert.Contains("INSERT OR IGNORE INTO telemetry_logs VALUES", capturedSql);
            Assert.Contains("exec-test-1", capturedSql);
        }

        [Fact]
        public async Task NativeDuckDb_FailsClosedWhenDatabasePathIsEmptyAndNoExecutorConfigured()
        {
            var options = new DuckDbSinkOptions
            {
                DatabasePath = "   ",
                TableName = "journal_logs",
                CustomCommandExecutor = null
            };

            await using var adapter = new DuckDbSinkAdapter(options);
            var batch = new List<TumLogEntry>
            {
                new TumLogEntry
                {
                    LogId = "journal-01",
                    EventName = "KERNEL.PROBE",
                    Category = LogCategory.SystemDiagnostic
                }
            };

            await Assert.ThrowsAsync<InvalidOperationException>(() => adapter.InitializeAsync());
            await Assert.ThrowsAsync<InvalidOperationException>(() => adapter.IngestBatchAsync(batch));
        }

        [Fact]
        public async Task NativeDuckDb_RoundTrip_PersistsFiveEntriesAndExactTamperProofHashesToDisk()
        {
            string testDir = Path.Combine(Path.GetTempPath(), "tum_duckdb_native_" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(testDir);
            string dbPath = Path.Combine(testDir, "tum_siem_edge.duckdb");

            try
            {
                var expectedHashes = new Dictionary<string, string>(StringComparer.Ordinal);
                var batch = new List<TumLogEntry>();
                var baseTime = new DateTimeOffset(2026, 11, 28, 7, 30, 0, TimeSpan.Zero);

                for (int i = 1; i <= 5; i++)
                {
                    string logId = $"duck-log-00{i}";
                    string hash = new string((char)('a' + i - 1), 64);
                    expectedHashes[logId] = hash;

                    batch.Add(new TumLogEntry
                    {
                        LogId = logId,
                        TimestampUtc = baseTime.AddSeconds(i),
                        EventName = $"AUTH.EVENT_{i}",
                        Category = LogCategory.AuditTrail,
                        Severity = i == 5 ? "Critical" : "Information",
                        ApplicationName = "TUM-OpenSIEM-Edge",
                        Environment = "Production",
                        UserId = i % 2 == 0 ? null : $"analyst-{i}",
                        ClientIp = $"10.20.0.{i}",
                        RequestPath = $"/api/v1/resource/{i}",
                        HttpMethod = "POST",
                        StatusCode = i == 5 ? 403 : 200,
                        ExecutionDurationMs = 1.25 * i,
                        PayloadSanitized = $"Sanitized payload #{i} with 'quoted' text",
                        PiiRedactedCount = i - 1,
                        TamperProofHash = hash,
                        PreviousEntryHash = new string('0', 64),
                        MerkleRoot = new string('f', 64),
                        CorrelationId = $"corr-00{i}",
                        StandardAction = "AUTH.VERIFY",
                        DefenseModeApplied = ThreatDefenseMode.AuditOnly,
                        ComplianceFlags = ComplianceStandard.ThaiComputerCrimeAct2560Sec26 | ComplianceStandard.ThaiPdpa
                    });
                }

                var options = new DuckDbSinkOptions
                {
                    DatabasePath = dbPath,
                    TableName = "tum_security_logs",
                    AutoCreateSchema = true,
                    IsEnabled = true,
                    CustomCommandExecutor = null
                };

                await using (var adapter = new DuckDbSinkAdapter(options))
                {
                    await adapter.InitializeAsync();
                    int inserted = await adapter.IngestBatchAsync(batch);
                    Assert.Equal(5, inserted);
                }

                Assert.True(File.Exists(dbPath), $"Expected DuckDB database file on disk at '{dbPath}'.");

                // Open a completely separate DuckDBConnection to verify durable on-disk persistence
                using var verifyConn = new DuckDBConnection($"Data Source={dbPath}");
                await verifyConn.OpenAsync();

                using (var countCmd = verifyConn.CreateCommand())
                {
                    countCmd.CommandText = "SELECT COUNT(*) FROM tum_security_logs;";
                    object? scalar = await countCmd.ExecuteScalarAsync();
                    Assert.Equal(5L, Convert.ToInt64(scalar));
                }

                var observedHashes = new Dictionary<string, string>(StringComparer.Ordinal);
                using (var selectCmd = verifyConn.CreateCommand())
                {
                    selectCmd.CommandText = "SELECT log_id, tamper_proof_hash FROM tum_security_logs ORDER BY log_id;";
                    using var reader = await selectCmd.ExecuteReaderAsync();
                    while (await reader.ReadAsync())
                    {
                        string id = reader.GetString(0);
                        string hash = reader.GetString(1);
                        observedHashes[id] = hash;
                    }
                }

                Assert.Equal(5, observedHashes.Count);
                foreach (var kvp in expectedHashes)
                {
                    Assert.True(observedHashes.TryGetValue(kvp.Key, out string? actualHash), $"Missing log_id '{kvp.Key}' in DuckDB.");
                    Assert.Equal(kvp.Value, actualHash);
                }
            }
            finally
            {
                if (Directory.Exists(testDir))
                {
                    try { Directory.Delete(testDir, true); } catch { }
                }
            }
        }
    }
}
