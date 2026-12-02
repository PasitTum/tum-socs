// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using Microsoft.Extensions.Configuration;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Hard deny-list for automated containment on OT/ICS assets (ISA/IEC 62443 zones L0-L2). No approval unlocks it: an
/// action on such a target is alert-only and handed to an OT engineer. A target is OT when it falls in a configured
/// CIDR (<c>Siem:Ot:ProtectedCidrs</c>), matches a configured host (<c>Siem:Ot:ProtectedHosts</c>), or is a device seen
/// in recent OT telemetry (the <c>device_id</c> or destination of an <c>OT.*</c> event).
/// </summary>
public sealed class OtActuationLock
{
    /// <summary>What the operator is told instead of an execution.</summary>
    public const string HandoffNotice =
        "OT/ICS target: automated containment is disabled (alert only). Hand this to the OT engineer on duty for a manual, plant-safe decision (ISA/IEC 62443).";

    private readonly IReadOnlyList<IPNetwork> _networks;
    private readonly List<string> _hosts;

    public OtActuationLock(IEnumerable<string>? protectedCidrs = null, IEnumerable<string>? protectedHosts = null)
    {
        _networks = (protectedCidrs ?? []).Where(c => !string.IsNullOrWhiteSpace(c)).Select(c =>
            IPNetwork.TryParse(c.Trim(), out var network)
                ? Normalize(network)
                : throw new InvalidOperationException($"Siem:Ot:ProtectedCidrs entry '{c}' is not a CIDR (e.g. 10.50.0.0/16).")).ToList();
        _hosts = (protectedHosts ?? []).Where(h => !string.IsNullOrWhiteSpace(h)).Select(h => h.Trim().TrimEnd('.')).ToList();
    }

    /// <summary>Reads <c>Siem:Ot:ProtectedCidrs</c> and <c>Siem:Ot:ProtectedHosts</c> (fails start-up on a malformed CIDR).</summary>
    public static OtActuationLock FromConfiguration(IConfiguration configuration)
        => new(configuration.GetSection("Siem:Ot:ProtectedCidrs").Get<string[]>(), configuration.GetSection("Siem:Ot:ProtectedHosts").Get<string[]>());

    /// <summary>Whether <paramref name="target"/> is a protected OT asset by configuration or by recent OT telemetry.</summary>
    public bool Protects(string? target, IEnumerable<TumLogEntry>? recent = null)
    {
        string t = (target ?? string.Empty).Trim().TrimEnd('.');
        if (t.Length == 0)
        {
            return false;
        }

        if (_hosts.Any(h => Same(h, t)) || (Ip(t) is { } ip && _networks.Any(n => n.Contains(ip))))
        {
            return true;
        }

        // A device the OT collector reported on (never the source of an OT event: that may be the intruder to block).
        return recent != null && recent.Any(e =>
            e.EventName != null && e.EventName.StartsWith("OT.", StringComparison.Ordinal) && e.Attributes != null &&
            ((e.Attributes.TryGetValue("device_id", out var device) && Same(device, t)) ||
             (e.Attributes.TryGetValue(TumLogAttributes.DestinationIp, out var dst) && Same(dst, t))));
    }

    /// <summary>Same address (fd00:50::9 = fd00:50:0:0:0:0:0:9, ::ffff:10.0.0.1 = 10.0.0.1) or same name, ignoring case.</summary>
    private static bool Same(string? a, string b)
        => a != null && (Ip(a) is { } x && Ip(b) is { } y ? x.Equals(y) : string.Equals(a.Trim().TrimEnd('.'), b, StringComparison.OrdinalIgnoreCase));

    /// <summary>An IPv4-mapped network (::ffff:10.50.0.0/112) as IPv4 (10.50.0.0/16), matching how targets are normalized.</summary>
    private static IPNetwork Normalize(IPNetwork network)
        => network.BaseAddress.IsIPv4MappedToIPv6 && network.PrefixLength >= 96
            ? new IPNetwork(network.BaseAddress.MapToIPv4(), network.PrefixLength - 96)
            : network;

    private static IPAddress? Ip(string text)
        => IPAddress.TryParse(text.Trim(), out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip) : null;
}
