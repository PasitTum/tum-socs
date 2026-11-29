// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Process-tree lineage per host and Living-off-the-Land intent chains. Process, file and network events are linked
/// through <c>pid</c>/<c>ppid</c> (key=value tokens in the payload; see docs/features/DETECTION_ENGINE.md), and a chain
/// is reported once when, within <see cref="Window"/>, all of these line up in one process subtree:
/// <list type="number">
/// <item>a network-facing service or AI agent process (web server, app runtime, agent framework) as the ancestor,</item>
/// <item>a shell, script interpreter or LotL tool (curl, kubectl, cloud CLIs, ...) below it,</item>
/// <item>a credential or secret read (<c>/etc/shadow</c>, cloud/kube/ssh credentials, <c>.env</c>, process environ),</item>
/// <item>an outbound connection to a public address.</item>
/// </list>
/// Steps are classified by binary name and path category, never by command-line flags, so polymorphic variants of the
/// same intent (curl or wget or python, cat or head or base64) land in the same chain.
/// ponytail: in-memory per instance and per host (capped); ClickHouse lineage queries are the upgrade path for
/// multi-replica or multi-day chains.
/// </summary>
public sealed class ProcessLineageTracker
{
    public const string Kind = BehavioralFindingKinds.LotlIntentChain;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(30);
    public const int MaxProcessesPerHost = 20_000;
    public const int MaxHosts = 5_000;
    private const int MaxDepth = 12;

    private static readonly Regex Token = new(@"(?<k>[A-Za-z_]+)=(?<v>""[^""]*""|\S+)", RegexOptions.Compiled, TimeSpan.FromMilliseconds(100));

    private static readonly HashSet<string> ServiceBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "nginx", "httpd", "apache2", "lighttpd", "caddy", "php-fpm", "php-cgi", "w3wp", "iisexpress", "tomcat", "java",
        "node", "deno", "bun", "gunicorn", "uvicorn", "uwsgi", "dotnet", "langflow", "flowise", "jupyter", "ollama", "ray"
    };

    private static readonly HashSet<string> LotlBinaries = new(StringComparer.OrdinalIgnoreCase)
    {
        "sh", "bash", "dash", "zsh", "ash", "ksh", "busybox", "cmd", "powershell", "pwsh", "python", "python3", "perl",
        "ruby", "php", "lua", "curl", "wget", "nc", "ncat", "socat", "openssl", "base64", "xxd", "cat", "head", "tail",
        "less", "more", "strings", "dd", "tar", "zip", "scp", "sftp", "rsync", "kubectl", "aws", "az", "gcloud", "gsutil",
        "certutil", "bitsadmin", "mshta", "rundll32", "regsvr32", "wmic", "env", "printenv"
    };

    private static readonly string[] CredentialPaths =
    [
        "/etc/shadow", "/etc/gshadow", "/.aws/credentials", "/.aws/config", "/.kube/config", "/.ssh/id_", "/.docker/config.json",
        "/.git-credentials", "/.netrc", "/.config/gcloud/", "/.azure/", "/environ", "/.env", "/var/run/secrets/kubernetes.io/",
        "\\sam", "\\security", "\\ntds.dit", "id_rsa", "id_ed25519", ".pgpass", "credentials.json"
    ];

    private sealed class Proc
    {
        public int Pid;
        public int Ppid;
        public string Exe = string.Empty;
        public DateTimeOffset Seen;
        public DateTimeOffset? CredentialReadAt;
        public string? CredentialPath;
    }

    private sealed class Host
    {
        public readonly Dictionary<int, Proc> Procs = new();
        public readonly HashSet<int> ReportedRoots = new();
        public DateTimeOffset LastSeen;
    }

    private readonly Dictionary<string, Host> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly TimeProvider _time;

    public ProcessLineageTracker(TimeProvider? timeProvider = null) => _time = timeProvider ?? TimeProvider.System;

    /// <summary>Records the event in its host's process tree; returns the finding when it completes an intent chain.</summary>
    public BehavioralFinding? Observe(TumLogEntry entry)
    {
        string name = entry.EventName ?? string.Empty;
        bool isProcess = name.StartsWith("PROCESS.", StringComparison.OrdinalIgnoreCase);
        bool isFile = name.StartsWith("FILE.", StringComparison.OrdinalIgnoreCase);
        bool isNet = name.StartsWith("NET.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("NETWORK.", StringComparison.OrdinalIgnoreCase);
        if (!isProcess && !isFile && !isNet)
        {
            return null;
        }

        var kv = Parse(entry.PayloadSanitized);
        if (!TryInt(kv, out int pid, "pid", "process_id"))
        {
            return null;
        }

        string host = string.IsNullOrWhiteSpace(entry.ApplicationName) ? entry.ClientIp : entry.ApplicationName;
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset at = entry.TimestampUtc == default || entry.TimestampUtc > now + TimeSpan.FromMinutes(5) ? now : entry.TimestampUtc;

        lock (_lock)
        {
            var h = HostFor(host, now);
            if (!h.Procs.TryGetValue(pid, out var proc))
            {
                if (h.Procs.Count >= MaxProcessesPerHost)
                {
                    foreach (int old in h.Procs.Values.OrderBy(p => p.Seen).Take(MaxProcessesPerHost / 10).Select(p => p.Pid).ToList())
                    {
                        h.Procs.Remove(old);
                    }
                }

                proc = new Proc { Pid = pid };
                h.Procs[pid] = proc;
            }

            proc.Seen = at;
            if (isProcess)
            {
                if (TryInt(kv, out int ppid, "ppid", "parent_pid", "parent_process_id"))
                {
                    proc.Ppid = ppid;
                }

                if (Get(kv, "exe", "image", "process", "comm") is { } exe)
                {
                    proc.Exe = BaseName(exe);
                }

                // A process may name its own credential target on the command line (cat ~/.aws/credentials).
                if (Get(kv, "cmd", "cmdline", "command_line") is { } cmd && CredentialPathIn(cmd) is { } fromCmd)
                {
                    proc.CredentialReadAt = at;
                    proc.CredentialPath = fromCmd;
                }

                return null;
            }

            if (isFile)
            {
                if (Get(kv, "path", "file", "target") is { } path && CredentialPathIn(path) is { } cred)
                {
                    proc.CredentialReadAt = at;
                    proc.CredentialPath = cred;
                }

                return null;
            }

            // Network: an outbound connection to a public address completes a chain if the subtree has the other steps.
            if (Get(kv, "dst", "dest_ip", "dst_ip", "remote_ip", "daddr") is not { } dst || !IsPublic(dst))
            {
                return null;
            }

            return Chain(h, proc, dst, at, host);
        }
    }

    private static BehavioralFinding? Chain(Host h, Proc connector, string dst, DateTimeOffset at, string host)
    {
        // Walk up from the connecting process: collect the lineage until a service ancestor is found.
        var lineage = new List<Proc>();
        var seen = new HashSet<int>();
        for (Proc? p = connector; p != null && lineage.Count < MaxDepth && seen.Add(p.Pid); p = h.Procs.GetValueOrDefault(p.Ppid))
        {
            if (at - p.Seen > Window && p != connector && !ServiceBinaries.Contains(p.Exe))
            {
                break;   // a stale link: not one episode
            }

            lineage.Add(p);
            if (ServiceBinaries.Contains(p.Exe) && lineage.Count > 1)
            {
                break;
            }
        }

        Proc root = lineage[^1];
        if (lineage.Count < 2 || !ServiceBinaries.Contains(root.Exe) || h.ReportedRoots.Contains(root.Pid))
        {
            return null;
        }

        var below = lineage.Take(lineage.Count - 1).ToList();   // everything under the service
        var lotl = below.FirstOrDefault(p => LotlBinaries.Contains(p.Exe));
        // The credential read may come from any process of the subtree under the service (a sibling of the connector too).
        var subtree = Descendants(h, root.Pid).Where(p => p.CredentialReadAt is { } t && at - t <= Window).ToList();
        var credential = below.FirstOrDefault(p => p.CredentialReadAt is { } t && at - t <= Window) ?? subtree.FirstOrDefault();
        if (lotl == null || credential == null)
        {
            return null;
        }

        h.ReportedRoots.Add(root.Pid);
        string chain = string.Join(" -> ", Enumerable.Reverse(lineage).Select(p => $"{(p.Exe.Length > 0 ? p.Exe : "?")}({p.Pid})"));
        return new BehavioralFinding
        {
            Kind = Kind,
            Source = host,
            Score = 90,
            Summary = $"{root.Exe} spawned {lotl.Exe}, read {credential.CredentialPath}, then connected to {dst}: {chain}",
            Features = new Dictionary<string, string>
            {
                ["host"] = host,
                ["service"] = root.Exe,
                ["lotlBinary"] = lotl.Exe,
                ["credentialPath"] = credential.CredentialPath!,
                ["destination"] = dst,
                ["lineage"] = chain,
                ["depth"] = lineage.Count.ToString(CultureInfo.InvariantCulture)
            }
        };
    }

    private static IEnumerable<Proc> Descendants(Host h, int rootPid)
    {
        var children = h.Procs.Values.ToLookup(p => p.Ppid);
        var stack = new Stack<int>([rootPid]);
        var seen = new HashSet<int> { rootPid };
        while (stack.Count > 0)
        {
            foreach (var child in children[stack.Pop()])
            {
                if (seen.Add(child.Pid))
                {
                    yield return child;
                    stack.Push(child.Pid);
                }
            }
        }
    }

    private Host HostFor(string host, DateTimeOffset now)
    {
        if (!_hosts.TryGetValue(host, out var h))
        {
            if (_hosts.Count >= MaxHosts)
            {
                foreach (var key in _hosts.OrderBy(kv => kv.Value.LastSeen).Take(MaxHosts / 10).Select(kv => kv.Key).ToList())
                {
                    _hosts.Remove(key);
                }
            }

            h = new Host();
            _hosts[host] = h;
        }

        h.LastSeen = now;
        return h;
    }

    private static Dictionary<string, string> Parse(string? payload)
    {
        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrEmpty(payload))
        {
            return kv;
        }

        try
        {
            foreach (Match m in Token.Matches(payload))
            {
                kv.TryAdd(m.Groups["k"].Value, m.Groups["v"].Value.Trim('"'));
            }
        }
        catch (RegexMatchTimeoutException)
        {
        }

        return kv;
    }

    private static string? Get(Dictionary<string, string> kv, params string[] keys)
        => keys.Select(k => kv.GetValueOrDefault(k)).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));

    private static bool TryInt(Dictionary<string, string> kv, out int value, params string[] keys)
    {
        value = 0;
        return Get(kv, keys) is { } s && int.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out value) && value > 0;
    }

    private static string BaseName(string exe)
    {
        string name = exe.Replace('\\', '/');
        name = name[(name.LastIndexOf('/') + 1)..];
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }

    private static string? CredentialPathIn(string text)
        => CredentialPaths.FirstOrDefault(p => text.Contains(p, StringComparison.OrdinalIgnoreCase)) is { } hit
            ? text.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault(t => t.Contains(hit, StringComparison.OrdinalIgnoreCase)) ?? hit
            : null;

    private static bool IsPublic(string dst)
    {
        string host = dst.Split(':')[0];
        if (dst.Count(c => c == ':') > 1)
        {
            host = dst.Trim('[', ']');   // IPv6
        }

        if (!IPAddress.TryParse(host, out var ip))
        {
            return !host.EndsWith(".local", StringComparison.OrdinalIgnoreCase) && !host.EndsWith(".internal", StringComparison.OrdinalIgnoreCase) &&
                   host.Contains('.');   // a DNS name: outbound unless clearly internal
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip))
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) ||
                     (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) || b[0] == 0);
        }

        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal);
    }
}
