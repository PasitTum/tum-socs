// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using Tum.Log;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Adapters.DuckDB;
using Tum.Trust.Security.Infrastructure.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class TumLogEnterpriseTests
    {
        private readonly TumPiiSanitizer _sanitizer = new();
        private readonly OutboundLeakDetector _outboundLeakDetector = new();
        private readonly EndpointRegistry _endpointRegistry = new();

        [Fact]
        public void OutboundLeakDetector_CatchesPiiAndSuppressesDbErrors()
        {
            string leakingResponse = @"{
                ""status"": ""error"",
                ""citizenId"": ""1100701234561"",
                ""debug"": ""Microsoft OLE DB Provider for SQL Server: syntax error at or near 'SELECT'""
            }";

            var (sanitized, leaks) = _outboundLeakDetector.InspectAndSanitizeOutbound(leakingResponse, 500);

            Assert.NotEmpty(leaks);
            Assert.Contains(leaks, l => l.LeakType == OutboundLeakType.PiiLeakagePrevented);
            Assert.Contains(leaks, l => l.LeakType == OutboundLeakType.DatabaseErrorSuppressed);

            Assert.DoesNotContain("1100701234561", sanitized);
            Assert.Contains("1-XXXX-XXXXX-XX-1", sanitized);
            Assert.DoesNotContain("Microsoft OLE DB Provider", sanitized);
            Assert.Contains("[SEC_SUPPRESSED:", sanitized);
        }

        [Fact]
        public void OutboundLeakDetector_BlocksPrivateKeyExfiltration()
        {
            string rawKeyResponse = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Y...==\n-----END RSA PRIVATE KEY-----";

            var (sanitized, leaks) = _outboundLeakDetector.InspectAndSanitizeOutbound(rawKeyResponse, 200);

            Assert.Single(leaks);
            Assert.Equal(OutboundLeakType.SecretTokenExposed, leaks[0].LeakType);
            Assert.Equal("Critical", leaks[0].Severity);
            Assert.Contains("[SEC_BLOCKED:", sanitized);
            Assert.DoesNotContain("BEGIN RSA PRIVATE KEY", sanitized);
        }

        [Fact]
        public void EndpointRegistry_AccuratelyTracksPiiRoutesAndRiskLevel()
        {
            _endpointRegistry.RecordEndpointAccess(
                "/api/v1/kyc/verify",
                "POST",
                hasInboundPii: true,
                hasOutboundPii: true,
                piiTypes: new[] { PiiType.ThaiNationalId, PiiType.PassportNumber },
                hasThreat: false);

            _endpointRegistry.RecordEndpointAccess(
                "/api/v1/public/ping",
                "GET",
                hasInboundPii: false,
                hasOutboundPii: false,
                piiTypes: Array.Empty<PiiType>(),
                hasThreat: false);

            var endpoints = _endpointRegistry.GetAllEndpoints();
            Assert.Equal(2, endpoints.Count);

            var kycProfile = _endpointRegistry.GetProfile("/api/v1/kyc/verify", "POST");
            Assert.NotNull(kycProfile);
            Assert.True(kycProfile.InboundPiiDetected);
            Assert.True(kycProfile.OutboundPiiDetected);
            Assert.Equal(2, kycProfile.ObservedPiiTypes.Count);
            Assert.Equal("Critical", kycProfile.RiskLevel);

            var pingProfile = _endpointRegistry.GetProfile("/api/v1/public/ping", "GET");
            Assert.NotNull(pingProfile);
            Assert.False(pingProfile.InboundPiiDetected);
            Assert.Equal("Low", pingProfile.RiskLevel);
        }

        [Theory]
        [InlineData("user login", 32, "USER_LOGIN")]
        [InlineData("payment.checkout.processed-success", 20, "PAYMENT.CHECKOUT.PRO")]
        [InlineData(null, 32, "GENERIC.EVENT")]
        [InlineData("", 32, "GENERIC.EVENT")]
        public void StandardEventAction_NormalizesAndEnforcesLength(string? raw, int maxLen, string expected)
        {
            string normalized = StandardEventAction.Normalize(raw, maxLen);
            Assert.Equal(expected, normalized);
            Assert.True(normalized.Length <= maxLen);
        }

        [Fact]
        public async Task MultiDestinationSink_DispatchesToLocalWormAndSyslog()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_sink_test_" + Guid.NewGuid().ToString("N"));
            using var udpListener = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)udpListener.Client.LocalEndPoint!).Port;

            var options = new TumLogOptions
            {
                StorageDirectory = tempDir,
                Destinations =
                {
                    new LogDestinationConfig { SinkType = StorageSinkType.LocalWormFile, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.SyslogRfc5424, IsEnabled = true, EndpointUri = $"syslog://127.0.0.1:{port}" }
                }
            };

            var engine = new TumLogEngine(options: options);

            try
            {
                var receiveTask = udpListener.ReceiveAsync();

                var entry = new TumLogEntry
                {
                    EventName = "AUTH.LOGIN",
                    Category = LogCategory.AuditTrail,
                    PayloadSanitized = "User login via ThaID successful",
                    ClientIp = "192.168.1.50",
                    RequestPath = "/api/v1/auth/login",
                    HttpMethod = "POST"
                };

                var result = await engine.LogAsync(entry);
                var completed = await Task.WhenAny(receiveTask, Task.Delay(2000));
                Assert.Same(receiveTask, completed);

                var datagram = await receiveTask;
                string receivedSyslog = Encoding.UTF8.GetString(datagram.Buffer);
                Assert.Contains("AUTH.LOGIN", receivedSyslog);
                Assert.Contains("User login via ThaID successful", receivedSyslog);

                Assert.NotNull(result);
                Assert.Contains(StorageSinkType.LocalWormFile, result.DispatchedSinks);
                Assert.Contains(StorageSinkType.SyslogRfc5424, result.DispatchedSinks);
                Assert.Empty(result.FailedSinks);

                // Verify endpoint cataloged
                var profile = engine.EndpointRegistry.GetProfile("/api/v1/auth/login", "POST");
                Assert.NotNull(profile);
                Assert.Equal(1, profile.TotalInvocationCount);
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public async Task LogSinkDispatcher_RecordsUnimplementedMissingAndFailingSinksInFailedSinks()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_sink_fail_test_" + Guid.NewGuid().ToString("N"));
            var options = new TumLogOptions
            {
                StorageDirectory = tempDir,
                Destinations =
                {
                    new LogDestinationConfig { SinkType = StorageSinkType.LocalWormFile, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.SyslogRfc5424, IsEnabled = true, EndpointUri = "" },
                    new LogDestinationConfig { SinkType = StorageSinkType.ElasticsearchOpenSearch, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.AwsS3ObjectLock, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.KafkaStreaming, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.ClickHouseColumnar, IsEnabled = true },
                    new LogDestinationConfig { SinkType = StorageSinkType.DuckDbEmbedded, IsEnabled = true }
                }
            };

            var storage = new TamperProofLogChain(options);
            var dispatcher = new LogSinkDispatcher(options, storage);

            try
            {
                var entry = new TumLogEntry
                {
                    EventName = "AUTH.LOGIN",
                    Category = LogCategory.AuditTrail,
                    PayloadSanitized = "Sink failure check"
                };

                var successful = await dispatcher.DispatchAsync(entry);

                Assert.Single(successful);
                Assert.Equal(StorageSinkType.LocalWormFile, successful[0]);
                Assert.True(entry.FailedSinks.ContainsKey(StorageSinkType.SyslogRfc5424));
                Assert.Equal("UNIMPLEMENTED_SINK", entry.FailedSinks[StorageSinkType.ElasticsearchOpenSearch]);
                Assert.Equal("UNIMPLEMENTED_SINK", entry.FailedSinks[StorageSinkType.AwsS3ObjectLock]);
                Assert.Equal("UNIMPLEMENTED_SINK", entry.FailedSinks[StorageSinkType.KafkaStreaming]);
                Assert.Equal("ADAPTER_DISABLED_OR_MISSING", entry.FailedSinks[StorageSinkType.ClickHouseColumnar]);
                Assert.Equal("ADAPTER_DISABLED_OR_MISSING", entry.FailedSinks[StorageSinkType.DuckDbEmbedded]);
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }

        [Fact]
        public void AddTumLog_RegistersColumnarAdaptersAsIColumnarSinkAdapter()
        {
            string tempDir = Path.Combine(Path.GetTempPath(), "tumlog_di_test_" + Guid.NewGuid().ToString("N"));
            try
            {
                var services = new ServiceCollection();
                services.AddTumLog(opts => opts.StorageDirectory = tempDir);
                using var provider = services.BuildServiceProvider();

                var adapters = provider.GetServices<IColumnarSinkAdapter>().ToList();
                Assert.Contains(adapters, a => a is ClickHouseSinkAdapter);
                Assert.Contains(adapters, a => a is DuckDbSinkAdapter);
                Assert.Same(provider.GetRequiredService<ClickHouseSinkAdapter>(), adapters.OfType<ClickHouseSinkAdapter>().Single());
                Assert.Same(provider.GetRequiredService<DuckDbSinkAdapter>(), adapters.OfType<DuckDbSinkAdapter>().Single());
            }
            finally
            {
                if (Directory.Exists(tempDir))
                {
                    try { Directory.Delete(tempDir, true); } catch { }
                }
            }
        }
    }
}
