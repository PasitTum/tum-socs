// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Configuration;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Which private-network AI endpoints may be reached (CWE-918). Loopback and public addresses are always allowed
/// (metadata/link-local stay blocked by the SSRF handler). Private ranges (RFC 1918, CGNAT 100.64/10, IPv6 ULA)
/// are refused unless the host is listed in <c>Ai:AllowedPrivateHosts</c> / <c>TUM_AI_ALLOWED_PRIVATE_HOSTS</c>
/// (comma-separated names or IPs) or <c>Ai:AllowPrivateNetworkEndpoints=true</c>. Enforced on every connection on
/// the resolved address, so a public-looking name that resolves to an internal IP is refused too.
/// </summary>
public sealed class AiNetworkPolicy
{
    private readonly HashSet<string> _allowedHosts;
    private readonly bool _allowAllPrivate;

    public AiNetworkPolicy(IEnumerable<string>? allowedPrivateHosts = null, bool allowAllPrivate = false)
    {
        _allowedHosts = new HashSet<string>(
            (allowedPrivateHosts ?? []).Select(h => h.Trim().TrimEnd('.')).Where(h => h.Length > 0),
            StringComparer.OrdinalIgnoreCase);
        _allowAllPrivate = allowAllPrivate;
    }

    public static AiNetworkPolicy FromConfiguration(IConfiguration configuration)
    {
        string raw = configuration["TUM_AI_ALLOWED_PRIVATE_HOSTS"] ?? configuration["Ai:AllowedPrivateHosts"] ?? string.Empty;
        bool allowAll = bool.TryParse(configuration["Ai:AllowPrivateNetworkEndpoints"], out bool flag) && flag;
        return new AiNetworkPolicy(raw.Split(',', StringSplitOptions.RemoveEmptyEntries), allowAll);
    }

    /// <summary>True if the host (name or literal IP) is on the private-endpoint allowlist.</summary>
    public bool IsAllowlistedHost(string? host)
        => !string.IsNullOrWhiteSpace(host) && _allowedHosts.Contains(host.Trim().TrimEnd('.'));

    /// <summary>Connection-time decision for <paramref name="host"/> resolved to <paramref name="address"/>.</summary>
    public bool IsAllowed(string host, IPAddress address)
        => !IsPrivate(address) || _allowAllPrivate || IsAllowlistedHost(host) || IsAllowlistedHost(address.ToString());

    public static bool IsPrivate(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            return b[0] == 10 ||
                   (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                   (b[0] == 192 && b[1] == 168) ||
                   (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        // fc00::/7 unique local addresses
        return ip.AddressFamily == AddressFamily.InterNetworkV6 && (b[0] & 0xfe) == 0xfc;
    }
}
