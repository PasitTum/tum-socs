// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Net.Http;
using System.Net.Sockets;

namespace Tum.Siem.Infrastructure;

/// <summary>
/// Shared SSRF, DNS-rebinding, redirect-blocking, and secret-file-permission helpers for outbound infrastructure clients.
/// </summary>
internal static class OutboundHttpSecurity
{
    private static readonly HashSet<string> BlockedMetadataHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "fd00:ec2::254"
    };

    public static bool IsBlockedMetadataOrLinkLocalHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        string normalized = host.Trim().TrimEnd('.');
        if (BlockedMetadataHosts.Contains(normalized))
        {
            return true;
        }

        return IPAddress.TryParse(normalized, out var ip) && IsBlockedMetadataOrLinkLocalAddress(ip);
    }

    public static bool IsBlockedMetadataOrLinkLocalAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            // 169.254.0.0/16 (AWS/GCP/Azure link-local IMDS) or 0.0.0.0/8 (unspecified/this-network)
            return (b[0] == 169 && b[1] == 254) || b[0] == 0;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any))
            {
                return true;
            }

            byte[] b = ip.GetAddressBytes();
            // fd00::/8 (Unique Local Address incl. fd00:ec2::254) or fe80::/10 (link-local)
            return b[0] == 0xfd || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
        }

        return false;
    }

    public static SocketsHttpHandler CreateSsrfProtectedHandler()
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (context, cancellationToken) =>
            {
                string host = context.DnsEndPoint.Host;
                if (IsBlockedMetadataOrLinkLocalHost(host))
                {
                    throw new HttpRequestException($"Blocked outbound request to metadata/link-local host '{host}'.");
                }

                IPAddress[] addresses = IPAddress.TryParse(host, out var literalIp)
                    ? [literalIp]
                    : await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);

                if (addresses.Length == 0 || addresses.Any(IsBlockedMetadataOrLinkLocalAddress))
                {
                    throw new HttpRequestException($"Blocked outbound request because DNS resolution for '{host}' returned an empty or restricted metadata/link-local IP address.");
                }

                Exception? lastError = null;
                foreach (var address in addresses)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                    {
                        NoDelay = true
                    };
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        socket.Dispose();
                        lastError = ex;
                    }
                }

                throw lastError ?? new HttpRequestException($"Unable to connect to resolved addresses for '{host}'.");
            }
        };
    }

    public static void RestrictUnixFilePermissions(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
        catch
        {
            // Ignore filesystems that do not support POSIX permissions.
        }
    }
}
