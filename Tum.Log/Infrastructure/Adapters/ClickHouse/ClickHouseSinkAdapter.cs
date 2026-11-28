// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Serialization;

namespace Tum.Trust.Security.Infrastructure.Adapters.ClickHouse
{
    public sealed class ClickHouseLogRow
    {
        [JsonPropertyName("log_id")]
        public string LogId { get; set; } = string.Empty;

        [JsonPropertyName("timestamp")]
        public string Timestamp { get; set; } = string.Empty;

        [JsonPropertyName("event_name")]
        public string EventName { get; set; } = string.Empty;

        [JsonPropertyName("category")]
        public string Category { get; set; } = string.Empty;

        [JsonPropertyName("severity")]
        public string Severity { get; set; } = string.Empty;

        [JsonPropertyName("application_name")]
        public string ApplicationName { get; set; } = string.Empty;

        [JsonPropertyName("environment")]
        public string Environment { get; set; } = string.Empty;

        [JsonPropertyName("user_id")]
        public string? UserId { get; set; }

        [JsonPropertyName("client_ip")]
        public string ClientIp { get; set; } = string.Empty;

        [JsonPropertyName("request_path")]
        public string? RequestPath { get; set; }

        [JsonPropertyName("http_method")]
        public string? HttpMethod { get; set; }

        [JsonPropertyName("status_code")]
        public int? StatusCode { get; set; }

        [JsonPropertyName("execution_duration_ms")]
        public double ExecutionDurationMs { get; set; }

        [JsonPropertyName("payload_sanitized")]
        public string PayloadSanitized { get; set; } = string.Empty;

        [JsonPropertyName("pii_redacted_count")]
        public int PiiRedactedCount { get; set; }

        [JsonPropertyName("tamper_proof_hash")]
        public string TamperProofHash { get; set; } = string.Empty;

        [JsonPropertyName("previous_entry_hash")]
        public string PreviousEntryHash { get; set; } = string.Empty;

        [JsonPropertyName("merkle_root")]
        public string MerkleRoot { get; set; } = string.Empty;

        [JsonPropertyName("correlation_id")]
        public string CorrelationId { get; set; } = string.Empty;

        [JsonPropertyName("standard_action")]
        public string StandardAction { get; set; } = string.Empty;

        [JsonPropertyName("defense_mode")]
        public string DefenseMode { get; set; } = string.Empty;

        [JsonPropertyName("compliance_flags")]
        public uint ComplianceFlags { get; set; }
    }
    /// <summary>
    /// High-throughput Columnar Storage Adapter streaming audit and threat logs to ClickHouse MergeTree tables.
    /// Engineered for .NET 8/10 AOT, zero-allocation buffering, and high-EPS ingestion.
    /// </summary>
    public class ClickHouseSinkAdapter : IColumnarSinkAdapter
    {
        private readonly ClickHouseSinkOptions _options;
        private readonly HttpClient _httpClient;
        private readonly bool _ownsHttpClient;
        private readonly ILogger<ClickHouseSinkAdapter> _logger;
        private bool _isInitialized;

        /// <inheritdoc />
        public StorageSinkType SinkType => StorageSinkType.ClickHouseColumnar;

        /// <inheritdoc />
        public bool IsEnabled => _options.IsEnabled;

        /// <summary>
        /// Initializes a new instance of the <see cref="ClickHouseSinkAdapter"/> class.
        /// </summary>
        /// <param name="options">Configuration options.</param>
        /// <param name="httpClient">Optional pre-configured HttpClient instance.</param>
        /// <param name="logger">Optional logger instance.</param>
        public ClickHouseSinkAdapter(
            ClickHouseSinkOptions? options = null,
            HttpClient? httpClient = null,
            ILogger<ClickHouseSinkAdapter>? logger = null)
        {
            _options = options ?? new ClickHouseSinkOptions();
            _logger = logger ?? NullLogger<ClickHouseSinkAdapter>.Instance;

            // Database and table names are interpolated into SQL (identifiers cannot be bound as parameters),
            // so reject anything that is not a plain identifier at construction time.
            ValidateIdentifier(_options.Database, nameof(_options.Database));
            ValidateIdentifier(_options.TableName, nameof(_options.TableName));

            if (httpClient != null)
            {
                _httpClient = httpClient;
                _ownsHttpClient = false;
            }
            else if (_options.CustomHttpMessageHandler != null)
            {
                _httpClient = new HttpClient(_options.CustomHttpMessageHandler);
                _ownsHttpClient = true;
            }
            else
            {
                _httpClient = new HttpClient();
                _ownsHttpClient = true;
            }

            if (!string.IsNullOrEmpty(_options.Username) && !string.IsNullOrEmpty(_options.Password))
            {
                var authBytes = Encoding.UTF8.GetBytes($"{_options.Username}:{_options.Password}");
                _httpClient.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Basic", Convert.ToBase64String(authBytes));
            }
        }

        /// <inheritdoc />
        public async Task InitializeAsync(CancellationToken cancellationToken = default)
        {
            if (!_options.IsEnabled)
            {
                return;
            }

            if (_isInitialized)
            {
                return;
            }

            if (!_options.AutoCreateSchema)
            {
                _isInitialized = true;
                return;
            }

            try
            {
                string endpoint = _options.EndpointUri.TrimEnd('/');

                // 1. Ensure Database Exists
                string createDbSql = $"CREATE DATABASE IF NOT EXISTS {_options.Database};";
                using var dbContent = new StringContent(createDbSql, Encoding.UTF8, "text/plain");
                var dbResponse = await _httpClient.PostAsync($"{endpoint}/", dbContent, cancellationToken).ConfigureAwait(false);
                dbResponse.EnsureSuccessStatusCode();

                // 2. Ensure Table Exists
                string createTableSql = GetSchemaDefinitionSql();
                using var tableContent = new StringContent(createTableSql, Encoding.UTF8, "text/plain");
                var tableResponse = await _httpClient.PostAsync($"{endpoint}/", tableContent, cancellationToken).ConfigureAwait(false);
                tableResponse.EnsureSuccessStatusCode();

                _isInitialized = true;
                _logger.LogInformation("ClickHouse table '{Database}.{TableName}' successfully initialized",
                    _options.Database, _options.TableName);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to auto-create ClickHouse schema at {Endpoint}: {Message}",
                    _options.EndpointUri, ex.Message);
                throw;
            }
        }

        /// <inheritdoc />
        public async Task<int> IngestBatchAsync(IReadOnlyList<TumLogEntry> batch, CancellationToken cancellationToken = default)
        {
            if (batch == null || batch.Count == 0 || !_options.IsEnabled)
            {
                return 0;
            }

            string payload = FormatJsonEachRowPayload(batch);
            string endpoint = _options.EndpointUri.TrimEnd('/');
            string insertQuery = $"INSERT INTO {_options.Database}.{_options.TableName} FORMAT JSONEachRow";

            // The dispatcher writes one entry per call. Synchronous single-row inserts each create a
            // MergeTree part and trip ClickHouse's "too many parts" limit under load, so let the server
            // buffer them (async_insert) while still acknowledging only after the flush (wait_for_async_insert).
            string requestUrl = $"{endpoint}/?query={Uri.EscapeDataString(insertQuery)}&async_insert=1&wait_for_async_insert=1";

            using var content = new StringContent(payload, Encoding.UTF8, "application/json");
            var response = await _httpClient.PostAsync(requestUrl, content, cancellationToken).ConfigureAwait(false);

            if (!response.IsSuccessStatusCode)
            {
                string errorBody = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                _logger.LogError("ClickHouse bulk ingestion failed with status {StatusCode}: {ErrorBody}",
                    response.StatusCode, errorBody);
                throw new HttpRequestException($"ClickHouse batch insertion error ({response.StatusCode}): {errorBody}");
            }

            return batch.Count;
        }

        /// <inheritdoc />
        public string GetSchemaDefinitionSql()
        {
            return $@"CREATE TABLE IF NOT EXISTS {_options.Database}.{_options.TableName} (
    log_id String,
    timestamp DateTime64(3, 'UTC'),
    event_name LowCardinality(String),
    category LowCardinality(String),
    severity LowCardinality(String),
    application_name LowCardinality(String),
    environment LowCardinality(String),
    user_id Nullable(String),
    client_ip String,
    request_path Nullable(String),
    http_method LowCardinality(Nullable(String)),
    status_code Nullable(Int32),
    execution_duration_ms Float64,
    payload_sanitized String,
    pii_redacted_count UInt32,
    tamper_proof_hash FixedString(64),
    previous_entry_hash FixedString(64),
    merkle_root FixedString(64),
    correlation_id String,
    standard_action LowCardinality(String),
    defense_mode LowCardinality(String),
    compliance_flags UInt32
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, category, severity, application_name);";
        }

        /// <summary>
        /// Formats a batch of log entries into newline-delimited ClickHouse JSONEachRow format
        /// with snake_case column names matching <see cref="GetSchemaDefinitionSql"/>.
        /// </summary>
        /// <param name="batch">The entries to format.</param>
        /// <returns>Newline-delimited JSON payload.</returns>
        public static string FormatJsonEachRowPayload(IReadOnlyList<TumLogEntry> batch)
        {
            var sb = new StringBuilder(batch.Count * 256);
            for (int i = 0; i < batch.Count; i++)
            {
                var entry = batch[i];
                var row = new ClickHouseLogRow
                {
                    LogId = entry.LogId,
                    Timestamp = entry.TimestampUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture),
                    EventName = entry.EventName,
                    Category = entry.Category.ToString(),
                    Severity = entry.Severity,
                    ApplicationName = entry.ApplicationName,
                    Environment = entry.Environment,
                    UserId = entry.UserId,
                    ClientIp = entry.ClientIp,
                    RequestPath = entry.RequestPath,
                    HttpMethod = entry.HttpMethod,
                    StatusCode = entry.StatusCode,
                    ExecutionDurationMs = entry.ExecutionDurationMs,
                    PayloadSanitized = entry.PayloadSanitized,
                    PiiRedactedCount = entry.PiiRedactedCount,
                    TamperProofHash = entry.TamperProofHash,
                    PreviousEntryHash = entry.PreviousEntryHash,
                    MerkleRoot = entry.MerkleRoot,
                    CorrelationId = entry.CorrelationId,
                    StandardAction = entry.StandardAction,
                    DefenseMode = entry.DefenseModeApplied.ToString(),
                    ComplianceFlags = (uint)entry.ComplianceFlags
                };
                string json = JsonSerializer.Serialize(row, TumLogJsonSerializerContext.Default.ClickHouseLogRow);
                sb.Append(json).Append('\n');
            }
            return sb.ToString();
        }

        /// <inheritdoc />
        private static readonly Regex IdentifierRegex = new(
            @"^[A-Za-z_][A-Za-z0-9_]{0,127}$",
            RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        private static void ValidateIdentifier(string? value, string name)
        {
            if (string.IsNullOrWhiteSpace(value) || !IdentifierRegex.IsMatch(value))
            {
                throw new ArgumentException(
                    $"ClickHouse {name} '{value}' is invalid. Allowed format: ^[A-Za-z_][A-Za-z0-9_]{{0,127}}$.", name);
            }
        }

        public void Dispose()
        {
            if (_ownsHttpClient)
            {
                _httpClient.Dispose();
            }
            GC.SuppressFinalize(this);
        }

        /// <inheritdoc />
        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
