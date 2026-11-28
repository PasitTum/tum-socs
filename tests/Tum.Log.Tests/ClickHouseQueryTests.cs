// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;
using Tum.Trust.Security.Infrastructure.Query;
using Xunit;

namespace Tum.Trust.Security.Tests
{
    public class ClickHouseQueryTranslatorTests
    {
        [Theory]
        [InlineData("\"x' OR 1=1 --\"", "x' OR 1=1 --")]
        [InlineData("user:\"a\\b' OR '1'='1\"", "a\\b' OR '1'='1")]
        [InlineData("path:\"/x'); DROP TABLE logs; --\"", "/x'); DROP TABLE logs; --")]
        public void User_Input_Never_Appears_In_Sql_Text(string query, string hostile)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);

            Assert.DoesNotContain("OR 1=1", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("DROP", filter.Sql, StringComparison.Ordinal);
            Assert.DoesNotContain("'1'='1", filter.Sql, StringComparison.Ordinal);
            Assert.Matches(@"\{q0:String\}", filter.Sql);
            Assert.Contains(filter.Parameters, p => p.Value.Contains(hostile.Replace("\\", "\\\\"), StringComparison.Ordinal));
        }

        [Theory]
        [InlineData("event:AUTH.*", "AUTH.%")]
        [InlineData("event:*LOGIN", "%LOGIN")]
        [InlineData("event:*LOG*", "%LOG%")]
        [InlineData("event:AUTH.LOGIN", "AUTH.LOGIN")]
        [InlineData("path:/api/100%_done*", "/api/100\\%\\_done%")]
        [InlineData("user:a*b", "a*b")]
        public void Wildcard_Fields_Map_To_Escaped_Like_Patterns(string query, string expectedPattern)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);

            var p = Assert.Single(filter.Parameters);
            Assert.Equal("String", p.Type);
            Assert.Equal(expectedPattern, p.Value);
            Assert.StartsWith("ilike(", filter.Sql);
        }

        [Fact]
        public void Nullable_Columns_Are_Coalesced_Like_The_In_Memory_Engine()
        {
            Assert.Contains("ifNull(user_id, '')", ClickHouseQueryTranslator.Translate("user:alice").Sql);
            Assert.Contains("ifNull(request_path, '')", ClickHouseQueryTranslator.Translate("path:/x").Sql);
            Assert.Contains("ifNull(http_method, '')", ClickHouseQueryTranslator.Translate("method:POST").Sql);
        }

        [Fact]
        public void Status_Is_Bound_As_Int32_And_Non_Numeric_Matches_Nothing()
        {
            var numeric = ClickHouseQueryTranslator.Translate("status:500");
            Assert.Equal("status_code = {q0:Int32}", numeric.Sql);
            Assert.Equal("500", Assert.Single(numeric.Parameters).Value);

            var junk = ClickHouseQueryTranslator.Translate("status:abc");
            Assert.Equal("0", junk.Sql);
            Assert.Empty(junk.Parameters);
        }

        [Fact]
        public void And_Binds_Tighter_Than_Or_And_Parentheses_Group()
        {
            var filter = ClickHouseQueryTranslator.Translate("category:AuditTrail OR category:SecurityThreat AND user:bob");
            Assert.Equal(
                "(ilike(category, {q0:String}) OR (ilike(category, {q1:String}) AND ilike(ifNull(user_id, ''), {q2:String})))",
                filter.Sql);

            var grouped = ClickHouseQueryTranslator.Translate("(category:AuditTrail OR category:PiiAccess) AND NOT user:bob");
            Assert.Equal(
                "((ilike(category, {q0:String}) OR ilike(category, {q1:String})) AND NOT (ilike(ifNull(user_id, ''), {q2:String})))",
                grouped.Sql);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("*")]
        public void Empty_Or_Star_Matches_Everything(string? query)
        {
            var filter = ClickHouseQueryTranslator.Translate(query);
            Assert.Equal("1", filter.Sql);
            Assert.Empty(filter.Parameters);
        }

        [Fact]
        public void Display_String_Escapes_Literals()
        {
            var filter = ClickHouseQueryTranslator.Translate("user:\"o'brien\\x\"");
            Assert.Equal("ilike(ifNull(user_id, ''), 'o\\'brien\\\\\\\\x')", filter.ToDisplayString());
        }
    }

    public class ClickHouseLogQueryStoreTests
    {
        private const string RowsBody =
            "{\"log_id\":\"a1\",\"timestamp\":\"2026-11-28 10:15:30.123\",\"event_name\":\"AUTH.FAIL\",\"category\":\"SecurityThreat\",\"severity\":\"Critical\",\"application_name\":\"sshd\",\"environment\":\"Production\",\"user_id\":\"root\",\"client_ip\":\"203.0.113.9\",\"request_path\":null,\"http_method\":null,\"status_code\":null,\"execution_duration_ms\":0,\"payload_sanitized\":\"Failed password for root\",\"pii_redacted_count\":0,\"tamper_proof_hash\":\"h1\",\"previous_entry_hash\":\"h0\",\"merkle_root\":\"m1\",\"correlation_id\":\"c1\",\"standard_action\":\"AUTH.FAIL\",\"defense_mode\":\"AuditOnly\",\"compliance_flags\":0}\n" +
            "{\"log_id\":\"a0\",\"timestamp\":\"2026-11-28 10:15:29.000\",\"event_name\":\"HTTP.REQUEST\",\"category\":\"AuditTrail\",\"severity\":\"Information\",\"application_name\":\"nginx\",\"environment\":\"Production\",\"user_id\":null,\"client_ip\":\"198.51.100.4\",\"request_path\":\"/login\",\"http_method\":\"POST\",\"status_code\":401,\"execution_duration_ms\":1.5,\"payload_sanitized\":\"POST /login 401\",\"pii_redacted_count\":0,\"tamper_proof_hash\":\"h0\",\"previous_entry_hash\":\"g\",\"merkle_root\":\"m0\",\"correlation_id\":\"c0\",\"standard_action\":\"HTTP.REQUEST\",\"defense_mode\":\"AuditOnly\",\"compliance_flags\":0}\n";

        private static ClickHouseSinkAdapter CreateAdapter(HttpMessageHandler handler, bool enabled = true) => new(new ClickHouseSinkOptions
        {
            EndpointUri = "http://clickhouse:8123/",
            Database = "siem",
            TableName = "events",
            IsEnabled = enabled,
            CustomHttpMessageHandler = handler
        });

        [Fact]
        public async Task QueryAsync_Sends_Parameterized_Count_And_Page_Queries_And_Maps_Rows()
        {
            var handler = new ScriptedHandler(
                Respond("2\n", summary: "{\"read_rows\":\"1234\",\"read_bytes\":\"99\"}"),
                Respond(RowsBody));
            var adapter = CreateAdapter(handler);

            var result = await adapter.QueryAsync(new EventQueryRequest
            {
                Query = "event:AUTH.* OR status:401",
                FromUtc = new DateTimeOffset(2026, 11, 28, 17, 0, 0, TimeSpan.FromHours(7)),
                Category = LogCategory.SecurityThreat,
                Limit = 50,
                Offset = 10
            });

            Assert.Equal(2, handler.Requests.Count);
            var (countUrl, countSql) = handler.Requests[0];
            var (rowsUrl, rowsSql) = handler.Requests[1];

            Assert.StartsWith("SELECT count() FROM siem.events WHERE (ilike(event_name, {q0:String}) OR status_code = {q1:Int32})", countSql);
            Assert.Contains("AND timestamp >= {r_from:DateTime64(3)}", countSql);
            Assert.Contains("AND category = {r_category:String}", countSql);
            Assert.Contains("ORDER BY timestamp DESC LIMIT 50 OFFSET 10 FORMAT JSONEachRow", rowsSql);

            string decoded = Uri.UnescapeDataString(rowsUrl);
            Assert.StartsWith("http://clickhouse:8123/?readonly=1&", decoded);
            Assert.Contains("param_q0=AUTH.%", decoded);
            Assert.Contains("param_q1=401", decoded);
            Assert.Contains("param_r_from=2026-11-28 10:00:00.000", decoded);
            Assert.Contains("param_r_category=SecurityThreat", decoded);
            Assert.Equal(countUrl, rowsUrl);

            Assert.Equal(LogQueryBackends.ClickHouse, result.Backend);
            Assert.Equal(2, result.TotalMatched);
            Assert.Equal(1234, result.TotalScanned);
            Assert.Equal(new[] { "a1", "a0" }, result.Items.Select(i => i.LogId));

            var first = result.Items[0];
            Assert.Equal(new DateTimeOffset(2026, 11, 28, 10, 15, 30, 123, TimeSpan.Zero), first.TimestampUtc);
            Assert.Equal(LogCategory.SecurityThreat, first.Category);
            Assert.Null(first.StatusCode);
            Assert.Null(first.RequestPath);
            Assert.Equal(401, result.Items[1].StatusCode);
            Assert.Equal("ilike(event_name, 'AUTH.%') OR status_code = 401", result.TranslatedSqlWhere.Trim('(', ')'));
        }

        [Fact]
        public async Task QueryAsync_Clamps_Limit_And_Offset()
        {
            var handler = new ScriptedHandler(Respond("0\n"), Respond(string.Empty));
            await CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*", Limit = 1_000_000, Offset = -5 });

            Assert.Contains("LIMIT 10000 OFFSET 0", handler.Requests[1].Sql);
        }

        [Fact]
        public async Task QueryAsync_Throws_LogStoreUnavailable_On_Server_Error()
        {
            var handler = new ScriptedHandler(Respond("Code: 60. DB::Exception: Table siem.events does not exist", HttpStatusCode.NotFound));
            var ex = await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }));
            Assert.DoesNotContain("DB::Exception", ex.Message);
        }

        [Fact]
        public async Task QueryAsync_Throws_LogStoreUnavailable_When_Unreachable()
        {
            var handler = new ScriptedHandler(_ => throw new HttpRequestException("connection refused"));
            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }));
        }

        [Fact]
        public async Task QueryAsync_Throws_LogStoreUnavailable_When_Disabled()
        {
            var handler = new ScriptedHandler();
            await Assert.ThrowsAsync<LogStoreUnavailableException>(
                () => CreateAdapter(handler, enabled: false).QueryAsync(new EventQueryRequest { Query = "*" }));
            Assert.Empty(handler.Requests);
        }

        [Fact]
        public async Task QueryAsync_Propagates_Caller_Cancellation()
        {
            using var cts = new CancellationTokenSource();
            cts.Cancel();
            var handler = new ScriptedHandler(_ => throw new TaskCanceledException());
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => CreateAdapter(handler).QueryAsync(new EventQueryRequest { Query = "*" }, cts.Token));
        }

        private static Func<HttpRequestMessage, HttpResponseMessage> Respond(
            string body, HttpStatusCode status = HttpStatusCode.OK, string? summary = null) => _ =>
        {
            var response = new HttpResponseMessage(status) { Content = new StringContent(body) };
            if (summary != null)
            {
                response.Headers.TryAddWithoutValidation("X-ClickHouse-Summary", summary);
            }

            return response;
        };

        private sealed class ScriptedHandler : HttpMessageHandler
        {
            private readonly Queue<Func<HttpRequestMessage, HttpResponseMessage>> _responses;

            public ScriptedHandler(params Func<HttpRequestMessage, HttpResponseMessage>[] responses)
                => _responses = new Queue<Func<HttpRequestMessage, HttpResponseMessage>>(responses);

            public List<(string Url, string Sql)> Requests { get; } = new();

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string sql = request.Content == null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
                Requests.Add((request.RequestUri!.AbsoluteUri, sql));
                return _responses.Dequeue()(request);
            }
        }
    }
}
