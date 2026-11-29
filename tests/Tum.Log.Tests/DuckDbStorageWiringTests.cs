// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using DuckDB.NET.Data;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>The server's DuckDB analytical projection: opt-in, fed from the sealed ledger, safe to replay.</summary>
    public class DuckDbStorageWiringTests : LedgerDirectoryFixture
    {
        private ServiceProvider BuildProvider(Dictionary<string, string?> extraConfig)
        {
            var values = new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = Dir,
                ["Siem:RulesDirectory"] = "nonexistent_rules_dir_for_fast_test"
            };
            foreach (var kv in extraConfig)
            {
                values[kv.Key] = kv.Value;
            }

            var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IConfiguration>(configuration);
            services.AddSiemInfrastructure(configuration);
            return services.BuildServiceProvider();
        }

        private static long Count(string databasePath, string table)
        {
            using var connection = new DuckDBConnection($"Data Source={databasePath}");
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = $"SELECT count(*) FROM {table}";
            return Convert.ToInt64(command.ExecuteScalar());
        }

        [Fact]
        public void Without_A_Database_Path_DuckDb_Stays_Inert()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>());

            Assert.DoesNotContain(provider.GetServices<ColumnarLedgerReplicator>(), r => r.SinkType == StorageSinkType.DuckDbEmbedded);
            Assert.False(provider.GetRequiredService<DuckDbSinkAdapter>().IsEnabled);
        }

        [Fact]
        public async Task With_A_Database_Path_The_Ledger_Replicates_Into_DuckDb_And_Replay_Is_Idempotent()
        {
            WriteLedger("20261129", "d1", "d2", "d3");
            using var provider = BuildProvider(new Dictionary<string, string?>
            {
                ["Siem:Storage:DuckDb:DatabasePath"] = "analytics/siem.duckdb",   // relative: next to the ledger
                ["Siem:Storage:DuckDb:Table"] = "events",
                ["Siem:Storage:DuckDb:BatchSize"] = "10"
            });

            var replicator = Assert.Single(provider.GetServices<ColumnarLedgerReplicator>());
            Assert.Equal(StorageSinkType.DuckDbEmbedded, replicator.SinkType);
            Assert.Single(provider.GetServices<IHostedService>().OfType<ColumnarReplicationService>());
            Assert.Equal(3, await replicator.ReplicateBatchAsync());

            // A crash between insert and checkpoint save re-sends the batch: it must not fail on the primary key.
            var adapter = provider.GetRequiredService<DuckDbSinkAdapter>();
            var again = new[] { new TumLogEntry { LogId = "d1", EventName = "AUTH.FAIL" } };
            Assert.Equal(1, await adapter.IngestBatchAsync(again));
            await adapter.DisposeAsync();

            Assert.Equal(3, Count(Path.Combine(Dir, "analytics", "siem.duckdb"), "events"));
        }

        [Fact]
        public void ClickHouse_And_DuckDb_Run_Side_By_Side_Under_One_Replication_Service()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>
            {
                ["Siem:Storage:ClickHouse:Endpoint"] = "http://127.0.0.1:8123",
                ["Siem:Storage:DuckDb:DatabasePath"] = "siem.duckdb"
            });

            Assert.Equal(
                new[] { StorageSinkType.ClickHouseColumnar, StorageSinkType.DuckDbEmbedded },
                provider.GetServices<ColumnarLedgerReplicator>().Select(r => r.SinkType).OrderBy(t => t));
            Assert.Single(provider.GetServices<IHostedService>().OfType<ColumnarReplicationService>());
        }

        [Fact]
        public void Checkpoint_Identity_Is_Case_Sensitive_And_Stable()
        {
            var upper = new Tum.Siem.Domain.Configuration.DuckDbStorageOptions { DatabasePath = "analytics/Events.duckdb" };
            var lower = new Tum.Siem.Domain.Configuration.DuckDbStorageOptions { DatabasePath = "analytics/events.duckdb" };
            string dir = Path.GetTempPath();

            Assert.NotEqual(upper.CheckpointFileName(dir), lower.CheckpointFileName(dir));   // distinct databases on Linux
            Assert.Equal(upper.CheckpointFileName(dir), new Tum.Siem.Domain.Configuration.DuckDbStorageOptions { DatabasePath = "analytics/Events.duckdb" }.CheckpointFileName(dir));
        }

        [Fact]
        public void Invalid_Table_Name_Fails_Start_Up()
            => Assert.Throws<InvalidOperationException>(() => BuildProvider(new Dictionary<string, string?>
            {
                ["Siem:Storage:DuckDb:DatabasePath"] = "siem.duckdb",
                ["Siem:Storage:DuckDb:Table"] = "events; DROP TABLE x"
            }));
    }
}
