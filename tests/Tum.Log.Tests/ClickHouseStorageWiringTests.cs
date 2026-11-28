// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Services;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    /// <summary>
    /// Verifies that the server actually writes to ClickHouse when (and only when)
    /// Siem:Storage:ClickHouse:Endpoint is configured.
    /// </summary>
    public class ClickHouseStorageWiringTests : IDisposable
    {
        private readonly string _storageDir = Path.Combine(Path.GetTempPath(), "ch_wiring_" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_storageDir))
            {
                try { Directory.Delete(_storageDir, true); } catch { }
            }
        }

        private ServiceProvider BuildProvider(Dictionary<string, string?> extraConfig)
        {
            var values = new Dictionary<string, string?>
            {
                ["Siem:StorageDirectory"] = _storageDir,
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

        private static bool HasInitializer(ServiceProvider provider)
            => provider.GetServices<IHostedService>().OfType<ColumnarStorageInitializer>().Any();

        [Fact]
        public void Without_Endpoint_ClickHouse_Is_Not_A_Destination_And_No_Initializer_Runs()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>());

            var options = provider.GetRequiredService<TumLogOptions>();
            Assert.DoesNotContain(options.Destinations, d => d.SinkType == StorageSinkType.ClickHouseColumnar);
            Assert.False(HasInitializer(provider));
        }

        [Fact]
        public void With_Endpoint_ClickHouse_Is_A_Destination_And_Adapter_Uses_Configured_Target()
        {
            using var provider = BuildProvider(new Dictionary<string, string?>
            {
                ["Siem:Storage:ClickHouse:Endpoint"] = " http://clickhouse:8123 ",
                ["Siem:Storage:ClickHouse:Database"] = "siem_prod",
                ["Siem:Storage:ClickHouse:Table"] = "events",
                ["Siem:Storage:ClickHouse:Username"] = "writer",
                ["Siem:Storage:ClickHouse:Password"] = "s3cret"
            });

            var options = provider.GetRequiredService<TumLogOptions>();
            var destination = Assert.Single(options.Destinations, d => d.SinkType == StorageSinkType.ClickHouseColumnar);
            Assert.Equal("http://clickhouse:8123", destination.EndpointUri);
            Assert.Equal("siem_prod.events", destination.TargetName);

            var sinkOptions = provider.GetRequiredService<ClickHouseSinkOptions>();
            Assert.Equal("http://clickhouse:8123", sinkOptions.EndpointUri);
            Assert.Equal("writer", sinkOptions.Username);
            Assert.Equal("s3cret", sinkOptions.Password);

            var adapter = provider.GetRequiredService<ClickHouseSinkAdapter>();
            Assert.Contains("CREATE TABLE IF NOT EXISTS siem_prod.events", adapter.GetSchemaDefinitionSql());

            Assert.True(HasInitializer(provider));
        }

        [Fact]
        public async Task Dispatcher_Writes_To_ClickHouse_With_Async_Insert_Settings()
        {
            var handler = new RecordingHandler();
            var tumOptions = new TumLogOptions { StorageDirectory = _storageDir };
            tumOptions.AddClickHouseSink("http://clickhouse:8123", "siem_prod", "events");
            var adapter = new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                EndpointUri = "http://clickhouse:8123",
                Database = "siem_prod",
                TableName = "events",
                CustomHttpMessageHandler = handler
            });
            var dispatcher = new LogSinkDispatcher(tumOptions, new TamperProofLogChain(tumOptions), new[] { adapter });

            var entry = new TumLogEntry { LogId = "ch-wiring-1", EventName = "AUTH.FAIL", ClientIp = "203.0.113.7" };
            var sinks = await dispatcher.DispatchAsync(entry);

            Assert.Contains(StorageSinkType.ClickHouseColumnar, sinks);
            Assert.Empty(entry.FailedSinks);
            string query = Uri.UnescapeDataString(handler.Requests.Single().RequestUri!.Query);
            Assert.Contains("INSERT INTO siem_prod.events FORMAT JSONEachRow", query);
            Assert.Contains("async_insert=1", query);
            Assert.Contains("wait_for_async_insert=1", query);
        }

        [Theory]
        [InlineData("siem; DROP TABLE x", "events")]
        [InlineData("siem", "events FORMAT CSV")]
        [InlineData("siem.other", "events")]
        [InlineData("", "events")]
        [InlineData("1siem", "events")]
        public void Adapter_Rejects_Non_Identifier_Database_Or_Table(string database, string table)
        {
            Assert.Throws<ArgumentException>(() => new ClickHouseSinkAdapter(new ClickHouseSinkOptions
            {
                Database = database,
                TableName = table
            }));
        }

        [Fact]
        public async Task Initializer_Retries_Until_Success_And_Skips_Sinks_That_Are_Not_Destinations()
        {
            var tumOptions = new TumLogOptions();
            tumOptions.AddClickHouseSink();
            var clickHouse = new FakeAdapter(StorageSinkType.ClickHouseColumnar, failuresBeforeSuccess: 2);
            var duckDb = new FakeAdapter(StorageSinkType.DuckDbEmbedded, failuresBeforeSuccess: 0);

            var initializer = new ColumnarStorageInitializer(
                new IColumnarSinkAdapter[] { clickHouse, duckDb },
                tumOptions,
                NullLogger<ColumnarStorageInitializer>.Instance,
                initialRetryDelay: TimeSpan.FromMilliseconds(1));

            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await initializer.StartAsync(timeout.Token);
            await initializer.ExecuteTask!.WaitAsync(timeout.Token);

            Assert.Equal(3, clickHouse.InitializeCalls);
            Assert.True(clickHouse.Initialized);
            Assert.Equal(0, duckDb.InitializeCalls);
        }

        [Fact]
        public async Task Initializer_Stops_Retrying_When_Host_Shuts_Down()
        {
            var tumOptions = new TumLogOptions();
            tumOptions.AddClickHouseSink();
            var neverUp = new FakeAdapter(StorageSinkType.ClickHouseColumnar, failuresBeforeSuccess: int.MaxValue);

            var initializer = new ColumnarStorageInitializer(
                new IColumnarSinkAdapter[] { neverUp },
                tumOptions,
                NullLogger<ColumnarStorageInitializer>.Instance,
                initialRetryDelay: TimeSpan.FromMilliseconds(1));

            await initializer.StartAsync(CancellationToken.None);
            await Task.Delay(50);
            await initializer.StopAsync(CancellationToken.None);

            Assert.True(initializer.ExecuteTask!.IsCompletedSuccessfully);
            Assert.False(neverUp.Initialized);
        }

        private sealed class RecordingHandler : HttpMessageHandler
        {
            public List<HttpRequestMessage> Requests { get; } = new();

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Requests.Add(request);
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Empty) });
            }
        }

        private sealed class FakeAdapter : IColumnarSinkAdapter
        {
            private readonly int _failuresBeforeSuccess;
            private int _calls;

            public FakeAdapter(StorageSinkType sinkType, int failuresBeforeSuccess)
            {
                SinkType = sinkType;
                _failuresBeforeSuccess = failuresBeforeSuccess;
            }

            public StorageSinkType SinkType { get; }
            public bool IsEnabled => true;
            public int InitializeCalls => Volatile.Read(ref _calls);
            public bool Initialized { get; private set; }

            public Task InitializeAsync(CancellationToken cancellationToken = default)
            {
                if (Interlocked.Increment(ref _calls) <= _failuresBeforeSuccess)
                {
                    throw new HttpRequestException("store unreachable");
                }

                Initialized = true;
                return Task.CompletedTask;
            }

            public Task<int> IngestBatchAsync(IReadOnlyList<TumLogEntry> batch, CancellationToken cancellationToken = default)
                => Task.FromResult(batch.Count);

            public string GetSchemaDefinitionSql() => string.Empty;

            public void Dispose() { }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
