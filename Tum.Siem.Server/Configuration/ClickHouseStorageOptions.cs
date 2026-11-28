// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Net;

namespace Tum.Siem.Server.Configuration;

/// <summary>
/// ClickHouse columnar log store settings, bound from <c>Siem:Storage:ClickHouse</c>
/// (environment: <c>Siem__Storage__ClickHouse__Endpoint</c>, ...).
/// The store is enabled only when <see cref="Endpoint"/> is set, mirroring how the
/// PostgreSQL control plane is enabled only when its connection string is set.
/// </summary>
public sealed class ClickHouseStorageOptions
{
    public const string SectionName = "Siem:Storage:ClickHouse";

    public string? Endpoint { get; set; }
    public string Database { get; set; } = "tum_siem";
    public string Table { get; set; } = "tum_security_logs";
    public string? Username { get; set; }
    public string? Password { get; set; }

    /// <summary>
    /// Allow sending credentials over plain <c>http://</c> to a non-loopback host. Set this only when the
    /// network path is private (e.g. a docker-compose network or an in-cluster Service).
    /// </summary>
    public bool AllowInsecureTransport { get; set; }

    /// <summary>Ledger entries written to ClickHouse per insert.</summary>
    public int BatchSize { get; set; } = 5000;

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Endpoint);

    /// <summary>
    /// Replication checkpoint file for this destination. It is keyed on endpoint, database and table, so
    /// pointing the store somewhere else starts a fresh checkpoint and the new destination receives the
    /// whole retained ledger (replay is idempotent), instead of silently inheriting the old position.
    /// </summary>
    public string CheckpointFileName
    {
        get
        {
            string identity = $"{Endpoint?.Trim().TrimEnd('/').ToLowerInvariant()}|{Database}|{Table}";
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(identity)));
            return $"clickhouse-{hash[..12].ToLowerInvariant()}.checkpoint.json";
        }
    }

    /// <summary>
    /// Fails start-up if credentials would cross a network in cleartext without an explicit opt-in.
    /// </summary>
    /// <exception cref="InvalidOperationException">Insecure configuration.</exception>
    public void Validate()
    {
        if (!IsConfigured)
        {
            return;
        }

        if (!Uri.TryCreate(Endpoint!.Trim(), UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException($"{SectionName}:Endpoint must be an absolute http(s) URL.");
        }

        if (BatchSize < 1)
        {
            throw new InvalidOperationException($"{SectionName}:BatchSize must be at least 1.");
        }

        bool sendsCredentials = !string.IsNullOrEmpty(Username) || !string.IsNullOrEmpty(Password);
        bool isLoopback = uri.IsLoopback || (IPAddress.TryParse(uri.Host, out var ip) && IPAddress.IsLoopback(ip));
        if (sendsCredentials && uri.Scheme == Uri.UriSchemeHttp && !isLoopback && !AllowInsecureTransport)
        {
            throw new InvalidOperationException(
                $"{SectionName}: credentials would be sent in cleartext to {uri.Host}. Use an https:// endpoint, " +
                $"or set {SectionName}:AllowInsecureTransport=true if the network path is private.");
        }
    }
}
