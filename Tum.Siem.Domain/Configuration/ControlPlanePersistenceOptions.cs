// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Configuration options for durable PostgreSQL control-plane persistence.
/// When <see cref="ConnectionString"/> is null or whitespace, services operate in
/// local atomic-JSON fallback mode (<c>LocalJsonStorage</c>).
/// </summary>
public sealed class ControlPlanePersistenceOptions
{
    public const string ConnectionStringName = "AppDatabase";
    public const string PostgresBackendName = "PostgreSQL";
    public const string LocalJsonBackendName = "LocalJsonStorage";

    public string? ConnectionString { get; set; }
    public int CommandTimeoutSeconds { get; set; } = 15;
    public bool AutoEnsureSchema { get; set; } = true;
}

/// <summary>
/// Exception thrown when a configured durable control-plane store is unreachable or fails a query.
/// Enforces fail-closed semantics (EI-VS Rule 2) rather than silently falling back to local JSON or synthetic data.
/// </summary>
public sealed class ControlPlanePersistenceException : Exception
{
    public int StatusCode { get; } = 503;

    public ControlPlanePersistenceException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
