// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Syslog receiver settings, bound from <c>Siem:Syslog</c> (environment: <c>Siem__Syslog__UdpPort</c>, ...).
/// Each transport is enabled only when its port is set; with neither set the listener is not registered.
/// Syslog is unauthenticated plaintext (RFC 5426 / RFC 6587): expose these ports only on trusted networks.
/// </summary>
public sealed class SyslogListenerOptions
{
    public const string SectionName = "Siem:Syslog";

    /// <summary>UDP port (RFC 5426). <c>0</c> binds an ephemeral port.</summary>
    public int? UdpPort { get; set; }

    /// <summary>TCP port (RFC 6587, octet-counting or newline framing). <c>0</c> binds an ephemeral port.</summary>
    public int? TcpPort { get; set; }

    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>Concurrent TCP senders; further connections are closed immediately.</summary>
    public int MaxTcpConnections { get; set; } = 256;

    /// <summary>A TCP connection that sends nothing for this long is closed.</summary>
    public int TcpIdleTimeoutSeconds { get; set; } = 300;

    /// <summary>
    /// Messages buffered between the network and the ingestion pipeline. When full, UDP messages are
    /// dropped and counted; TCP senders are slowed down (backpressure).
    /// </summary>
    public int QueueCapacity { get; set; } = 10_000;

    public bool IsEnabled => UdpPort.HasValue || TcpPort.HasValue;
}
