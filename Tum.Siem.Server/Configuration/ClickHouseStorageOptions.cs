// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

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

    public bool IsConfigured => !string.IsNullOrWhiteSpace(Endpoint);
}
