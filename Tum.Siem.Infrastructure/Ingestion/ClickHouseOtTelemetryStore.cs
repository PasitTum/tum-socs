// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tum.Log.Infrastructure.Decoders;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Adapters.ClickHouse;

namespace Tum.Siem.Infrastructure.Ingestion;

/// <summary>
/// OT samples into <c>ot_telemetry_metrics</c> (MergeTree, daily partitions, 90-day TTL, Delta/Gorilla + ZSTD codecs).
/// Samples are buffered (bounded) and written in batches every second or every <see cref="BatchSize"/> rows; a failed
/// write is retried with the same rows, and a full buffer drops new samples and counts them.
/// </summary>
public sealed class ClickHouseOtTelemetryStore : BackgroundService, IOtTelemetryStore
{
    /// <summary>The table name, beside the log table in the same database.</summary>
    public const string TableName = "ot_telemetry_metrics";

    /// <summary>Rows per insert.</summary>
    public const int BatchSize = 5000;

    // ponytail: in-memory buffer, ~100k samples (minutes at fleet rate); a disk spool belongs to the collector (TS-77).
    private const int Capacity = 100_000;

    private readonly ClickHouseSinkAdapter _clickHouse;
    private readonly ILogger<ClickHouseOtTelemetryStore> _logger;
    private readonly Channel<TumLogEntry> _buffer = Channel.CreateBounded<TumLogEntry>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });
    private long _dropped;

    public ClickHouseOtTelemetryStore(ClickHouseSinkAdapter clickHouse, ILogger<ClickHouseOtTelemetryStore> logger)
    {
        _clickHouse = clickHouse ?? throw new ArgumentNullException(nameof(clickHouse));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public bool IsEnabled => _clickHouse.IsEnabled;

    /// <inheritdoc />
    public long DroppedSamples => Interlocked.Read(ref _dropped);

    /// <inheritdoc />
    public bool TryAppend(TumLogEntry sample)
    {
        if (_buffer.Writer.TryWrite(sample))
        {
            return true;
        }

        if (Interlocked.Increment(ref _dropped) % 1000 == 1)
        {
            _logger.LogWarning("OT telemetry buffer full: {Dropped} samples dropped so far", DroppedSamples);
        }

        return false;
    }

    /// <summary>The table DDL for <paramref name="database"/>.</summary>
    public static string SchemaSql(string database) => $"""
        CREATE TABLE IF NOT EXISTS {database}.{TableName} (
            timestamp DateTime64(3, 'UTC') CODEC(Delta, ZSTD),
            facility_zone LowCardinality(String),
            device_id LowCardinality(String),
            protocol LowCardinality(String),
            src_ip String,
            dst_port UInt16,
            function_code LowCardinality(String),
            register_or_topic String,
            metric_name LowCardinality(String),
            metric_value Nullable(Float64) CODEC(Gorilla, ZSTD),
            log_id String CODEC(ZSTD)
        ) ENGINE = MergeTree
        PARTITION BY toDate(timestamp)
        ORDER BY (device_id, metric_name, timestamp)
        TTL toDateTime(timestamp) + INTERVAL 90 DAY
        """;

    /// <summary>One JSONEachRow line per sample; an unreadable value is written as null, never 0.</summary>
    public static string FormatRows(IEnumerable<TumLogEntry> samples)
    {
        using var stream = new MemoryStream();
        foreach (var s in samples)
        {
            using (var w = new Utf8JsonWriter(stream))
            {
                var a = s.Attributes ?? new Dictionary<string, string>();
                string Attr(string key) => a.TryGetValue(key, out var v) ? v : string.Empty;

                w.WriteStartObject();
                w.WriteString("timestamp", s.TimestampUtc.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture));
                w.WriteString("facility_zone", Attr(OtFields.FacilityZone));
                w.WriteString("device_id", Attr(OtFields.DeviceId));
                w.WriteString("protocol", Attr(OtFields.Protocol));
                w.WriteString("src_ip", s.ClientIp ?? string.Empty);
                w.WriteNumber("dst_port", ushort.TryParse(Attr(TumLogAttributes.DestinationPort), NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) ? port : 0);
                w.WriteString("function_code", Attr(OtFields.FunctionCode));
                w.WriteString("register_or_topic", Attr(OtFields.RegisterOrTopic));
                w.WriteString("metric_name", Attr(OtFields.MetricName));
                if (double.TryParse(Attr(OtFields.MetricValue), NumberStyles.Float, CultureInfo.InvariantCulture, out double value) && double.IsFinite(value))
                {
                    w.WriteNumber("metric_value", value);
                }
                else
                {
                    w.WriteNull("metric_value");
                }

                w.WriteString("log_id", s.LogId);
                w.WriteEndObject();
            }

            stream.WriteByte((byte)'\n');
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pending = new List<TumLogEntry>(BatchSize);
        bool schemaReady = false;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        while (!stoppingToken.IsCancellationRequested)
        {
            // A ClickHouse outage at start-up must not stop the host: retry the DDL each tick, buffering meanwhile.
            schemaReady = schemaReady || await TryCreateSchemaAsync(stoppingToken).ConfigureAwait(false);
            if (schemaReady)
            {
                await FlushOnceAsync(pending, stoppingToken).ConfigureAwait(false);
            }

            try
            {
                await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        if (schemaReady)
        {
            await FlushOnceAsync(pending, CancellationToken.None).ConfigureAwait(false);   // drain on shutdown
        }
    }

    private async Task<bool> TryCreateSchemaAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _clickHouse.ExecuteAsync(SchemaSql(_clickHouse.Database), cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(ex, "Could not create {Table}; samples stay buffered and the DDL is retried", TableName);
            return false;
        }
    }

    /// <summary>Moves buffered samples into <paramref name="pending"/> and writes them in batches; keeps them on failure.</summary>
    public async Task FlushOnceAsync(List<TumLogEntry> pending, CancellationToken cancellationToken)
    {
        while (true)
        {
            while (pending.Count < BatchSize && _buffer.Reader.TryRead(out var sample))
            {
                pending.Add(sample);
            }

            if (pending.Count == 0)
            {
                return;
            }

            try
            {
                await _clickHouse.InsertJsonEachRowAsync(TableName, FormatRows(pending), cancellationToken).ConfigureAwait(false);
                pending.Clear();
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "OT telemetry insert failed; {Count} samples kept for the next attempt", pending.Count);
                return;
            }
        }
    }
}
