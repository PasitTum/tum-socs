// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Core.Models.Query;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// The built-in hunt hypotheses, run over <see cref="ILogQueryStore"/> with paging (ClickHouse history when configured,
/// not the 800-entry recent window), with a persisted audit record per run. Suggested containment is only ever
/// registered as a pending proposal in the human approval gate; a hunt never executes anything.
/// </summary>
public sealed class AutonomousHuntService : IAutonomousHuntService
{
    /// <summary>Rows per query page.</summary>
    public const int PageSize = 1_000;

    /// <summary>Rows one query may read in a run; beyond it the run is marked truncated.</summary>
    public const int MaxRowsPerQuery = 50_000;

    /// <summary>Longest window one run may cover.</summary>
    public static readonly TimeSpan MaxWindow = TimeSpan.FromDays(7);

    /// <summary>H1: a POST body at least this large (BytesReceived or request_length) is oversized.</summary>
    public const long OversizedPostBytes = 1_000_000;

    /// <summary>H1: the outbound connection must follow the upload within this time.</summary>
    public static readonly TimeSpan EgressWithin = TimeSpan.FromMinutes(10);

    /// <summary>H1: a destination allowed at most this many times in the window plus a day before it is rare.</summary>
    public const int RareDestinationMaxSeen = 2;

    /// <summary>H2: AUTH.FAILED counts are bucketed by this.</summary>
    public static readonly TimeSpan BurstBucket = TimeSpan.FromMinutes(5);

    /// <summary>H2: a bucket is a burst at this z-score over the preceding day, with at least <see cref="BurstMinCount"/> failures.</summary>
    public const double BurstZ = 3.0;

    /// <summary>H2: minimum failures in a burst bucket.</summary>
    public const int BurstMinCount = 10;

    private const int MaxRunsKept = 500;
    private static readonly TimeSpan Baseline = TimeSpan.FromDays(1);
    private static readonly TimeSpan ProposalDedupe = TimeSpan.FromDays(1);
    private static readonly string[] AppEndpointSuffixes = [".php", ".jsp", ".jspx", ".do", ".action"];

    private readonly ILogQueryStore _store;
    private readonly IContainmentApprovalService _containment;
    private readonly string _runsFile;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private readonly object _lock = new();
    private readonly List<HuntRunRecord> _runs = new();
    private readonly Dictionary<string, DateTimeOffset> _proposed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Func<Scan, DateTimeOffset, DateTimeOffset, string, CancellationToken, Task<IReadOnlyList<HuntFinding>>>> _hunts;

    public AutonomousHuntService(ILogQueryStore store, IContainmentApprovalService containment, string runsFilePath, TimeProvider? timeProvider = null, ILogger<AutonomousHuntService>? logger = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _containment = containment ?? throw new ArgumentNullException(nameof(containment));
        _runsFile = runsFilePath ?? throw new ArgumentNullException(nameof(runsFilePath));
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger<AutonomousHuntService>.Instance;
        _hunts = new Dictionary<string, Func<Scan, DateTimeOffset, DateTimeOffset, string, CancellationToken, Task<IReadOnlyList<HuntFinding>>>>(StringComparer.Ordinal)
        {
            [HuntTemplates.WebUploadThenRareEgress] = HuntWebUploadThenRareEgressAsync,
            [HuntTemplates.OutageAuthBurst] = (scan, from, to, _, ct) => HuntOutageAuthBurstAsync(scan, from, to, ct)
        };
        LoadRuns();
    }

    public IReadOnlyList<HuntRunRecord> ListRuns(int limit = 50)
    {
        lock (_lock)
        {
            return _runs.AsEnumerable().Reverse().Take(Math.Clamp(limit, 1, MaxRunsKept)).ToList();
        }
    }

    public async Task<HuntRunRecord> RunAsync(string template, DateTimeOffset fromUtc, DateTimeOffset toUtc, string trigger, string? requestedBy, CancellationToken cancellationToken = default)
    {
        // Dispatch by lookup: the name only selects one of the built-in hunts (the API is behind hunting:run).
        if (template == null || !_hunts.TryGetValue(template, out var hunt))
        {
            throw new ArgumentException($"Unknown hunt template '{template}'. Known: {string.Join(", ", HuntTemplates.All)}.");
        }

        if (toUtc <= fromUtc || toUtc - fromUtc > MaxWindow)
        {
            throw new ArgumentException($"The hunt window must be non-empty and at most {MaxWindow.TotalDays:0} days.");
        }

        var scan = new Scan();
        DateTimeOffset started = _time.GetUtcNow();
        string id = Guid.NewGuid().ToString("N");
        IReadOnlyList<HuntFinding> findings = Array.Empty<HuntFinding>();
        string status = "completed";
        string? error = null;
        try
        {
            findings = await hunt(scan, fromUtc, toUtc, id, cancellationToken).ConfigureAwait(false);
        }
        catch (LogStoreUnavailableException ex)
        {
            status = "failed";
            error = ex.Message;
        }

        var record = new HuntRunRecord
        {
            Id = id,
            Template = template,
            Trigger = trigger,
            RequestedBy = requestedBy,
            StartedAtUtc = started,
            FinishedAtUtc = _time.GetUtcNow(),
            WindowFromUtc = fromUtc,
            WindowToUtc = toUtc,
            Backend = scan.Backend,
            EventsScanned = scan.Scanned,
            Truncated = scan.Truncated,
            Status = status,
            Error = error,
            Findings = findings
        };
        Persist(record);
        return record;
    }

    // ---------------- H1 ----------------

    private async Task<IReadOnlyList<HuntFinding>> HuntWebUploadThenRareEgressAsync(Scan scan, DateTimeOffset from, DateTimeOffset to, string runId, CancellationToken ct)
    {
        var uploads = (await QueryAllAsync(scan, "method:POST", from, to, ct).ConfigureAwait(false))
            .Where(e => HostOf(e) != null && IsAppEndpoint(e.RequestPath) && BodyBytes(e) >= OversizedPostBytes)
            .ToList();
        if (uploads.Count == 0)
        {
            return Array.Empty<HuntFinding>();
        }

        var allows = (await QueryAllAsync(scan, "event:FIREWALL.ALLOW", from - Baseline, to + EgressWithin, ct).ConfigureAwait(false))
            .Where(e => HostOf(e) != null && IsPublic(Destination(e)))
            .ToList();
        var seen = allows.GroupBy(e => Destination(e)!, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);

        var pairs = uploads.SelectMany(u => allows
                .Where(a => a.TimestampUtc >= u.TimestampUtc && a.TimestampUtc <= u.TimestampUtc + EgressWithin &&
                            string.Equals(HostOf(a), HostOf(u), StringComparison.OrdinalIgnoreCase) &&
                            seen[Destination(a)!] <= RareDestinationMaxSeen)
                .Select(a => (Upload: u, Allow: a)))
            .ToList();

        var findings = new List<HuntFinding>();
        foreach (var group in pairs.GroupBy(p => (Host: HostOf(p.Upload)!.ToLowerInvariant(), Dst: Destination(p.Allow)!)))
        {
            var first = group.Min(p => p.Upload.TimestampUtc);
            var last = group.Max(p => p.Allow.TimestampUtc);
            string path = group.First().Upload.RequestPath ?? string.Empty;
            string summary = $"{group.Key.Host}: oversized POST to {path} followed within {EgressWithin.TotalMinutes:0} min by an allowed outbound connection to rare destination {group.Key.Dst} (seen {seen[group.Key.Dst]}x).";
            findings.Add(new HuntFinding
            {
                Template = HuntTemplates.WebUploadThenRareEgress,
                Summary = summary,
                Entity = group.Key.Dst,
                FirstSeenUtc = first,
                LastSeenUtc = last,
                EvidenceLogIds = group.SelectMany(p => new[] { p.Upload.LogId, p.Allow.LogId }).Distinct().Take(50).ToList(),
                ProposedContainmentId = await ProposeBlockAsync(group.Key.Dst, summary, runId, ct).ConfigureAwait(false)
            });
        }

        return findings;
    }

    /// <summary>A pending block-indicator proposal for the human gate (once a day per destination); never executed here.</summary>
    private async Task<string?> ProposeBlockAsync(string destination, string reason, string runId, CancellationToken ct)
    {
        DateTimeOffset now = _time.GetUtcNow();
        lock (_lock)
        {
            if (_proposed.TryGetValue(destination, out var at) && now - at < ProposalDedupe)
            {
                return null;
            }

            _proposed[destination] = now;
        }

        var analysis = new AiThreatAnalysisResponse
        {
            Provider = "autonomous-hunt",
            Model = HuntTemplates.WebUploadThenRareEgress,
            PromptSha256 = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(runId + "|" + destination))).ToLowerInvariant(),
            ContainmentProposals = [new ContainmentProposalDto { Action = ContainmentActionKinds.BlockIndicator, Target = destination, Reason = reason }]
        };
        var registered = await _containment.RegisterAsync(analysis, "autonomous-hunt", ct).ConfigureAwait(false);
        return registered.ContainmentProposals.FirstOrDefault()?.Id;
    }

    // ---------------- H2 ----------------

    private async Task<IReadOnlyList<HuntFinding>> HuntOutageAuthBurstAsync(Scan scan, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var signals = (await QueryAllAsync(scan, "outage OR degraded", from, to, ct).ConfigureAwait(false))
            .Where(e => ContainsAny(e.EventName, "OUTAGE", "DEGRADED", "SERVICE_HEALTH", "SERVICEHEALTH") ||
                        ContainsAny(e.PayloadSanitized, "outage", "degraded", "service health"))
            .ToList();
        if (signals.Count == 0)
        {
            return Array.Empty<HuntFinding>();
        }

        DateTimeOffset baselineStart = from - Baseline;
        var failures = await QueryAllAsync(scan, "event:AUTH.FAILED OR event:AUTH.FAILURE", baselineStart, to, ct).ConfigureAwait(false);
        var counts = failures.GroupBy(e => Bucket(e.TimestampUtc, baselineStart)).ToDictionary(g => g.Key, g => g.ToList());
        long firstWindowBucket = Bucket(from, baselineStart);
        var baseline = Enumerable.Range(0, (int)firstWindowBucket).Select(b => (double)(counts.TryGetValue(b, out var l) ? l.Count : 0)).ToList();
        double mean = baseline.Count == 0 ? 0 : baseline.Average();
        double std = baseline.Count == 0 ? 0 : Math.Sqrt(baseline.Sum(c => (c - mean) * (c - mean)) / baseline.Count);
        var bursts = counts.Where(kv => kv.Key >= firstWindowBucket && kv.Value.Count >= BurstMinCount && (kv.Value.Count - mean) / Math.Max(std, 1.0) >= BurstZ)
            .ToDictionary(kv => kv.Key, kv => kv.Value);

        var anomalies = (await QueryAllAsync(scan, "oauth OR consent OR phish OR phishing", from, to, ct).ConfigureAwait(false))
            .Where(e => ContainsAny(e.EventName, "OAUTH", "CONSENT", "PHISH"))
            .ToList();

        var findings = new List<HuntFinding>();
        foreach (var service in signals.GroupBy(s => string.IsNullOrWhiteSpace(s.ApplicationName) ? "cloud-service" : s.ApplicationName, StringComparer.OrdinalIgnoreCase))
        {
            DateTimeOffset windowStart = service.Min(s => s.TimestampUtc) - TimeSpan.FromMinutes(30);
            DateTimeOffset windowEnd = service.Max(s => s.TimestampUtc) + TimeSpan.FromHours(2);
            var burstEvents = bursts.Where(b => BucketStart(b.Key, baselineStart) + BurstBucket > windowStart && BucketStart(b.Key, baselineStart) < windowEnd)
                .SelectMany(b => b.Value).ToList();
            if (burstEvents.Count == 0)
            {
                continue;
            }

            var related = anomalies.Where(a => a.TimestampUtc >= windowStart && a.TimestampUtc <= windowEnd).ToList();
            findings.Add(new HuntFinding
            {
                Template = HuntTemplates.OutageAuthBurst,
                Summary = $"{service.Key}: outage signal with an AUTH.FAILED burst ({burstEvents.Count} failures, baseline {mean.ToString("0.0", CultureInfo.InvariantCulture)} per {BurstBucket.TotalMinutes:0} min)" +
                          (related.Count > 0 ? $" and {related.Count} OAuth/phishing anomalies in the same window." : "."),
                Entity = service.Key,
                FirstSeenUtc = new[] { service.Min(s => s.TimestampUtc), burstEvents.Min(e => e.TimestampUtc) }.Min(),
                LastSeenUtc = new[] { service.Max(s => s.TimestampUtc), burstEvents.Max(e => e.TimestampUtc) }.Max(),
                EvidenceLogIds = service.Select(s => s.LogId).Concat(related.Select(r => r.LogId)).Concat(burstEvents.Select(e => e.LogId)).Distinct().Take(50).ToList()
            });
        }

        return findings;
    }

    // ---------------- helpers ----------------

    private sealed class Scan
    {
        public long Scanned;
        public bool Truncated;
        public string Backend = string.Empty;
    }

    private async Task<List<TumLogEntry>> QueryAllAsync(Scan scan, string query, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        var all = new List<TumLogEntry>();
        for (int offset = 0; ; offset += PageSize)
        {
            if (offset >= MaxRowsPerQuery)
            {
                scan.Truncated = true;
                break;
            }

            var page = await _store.QueryAsync(new EventQueryRequest { Query = query, FromUtc = from, ToUtc = to, Limit = PageSize, Offset = offset }, ct).ConfigureAwait(false);
            scan.Backend = page.Backend;
            all.AddRange(page.Items);
            scan.Scanned += page.Items.Count;
            if (page.Items.Count < PageSize)
            {
                break;
            }
        }

        return all;
    }

    /// <summary>The host the event happened on; both sides of H1 need it (agent-ingested logs carry it).</summary>
    private static string? HostOf(TumLogEntry e)
        => e.Attributes != null && e.Attributes.TryGetValue(TumLogAttributes.Hostname, out var h) && !string.IsNullOrWhiteSpace(h) ? h.Trim() : null;

    private static string? Destination(TumLogEntry e)
        => e.Attributes != null && e.Attributes.TryGetValue(TumLogAttributes.DestinationIp, out var d) ? d : null;

    private static long BodyBytes(TumLogEntry e)
    {
        if (e.Attributes == null)
        {
            return 0;
        }

        foreach (string key in new[] { TumLogAttributes.BytesReceived, "request_length" })
        {
            if (e.Attributes.TryGetValue(key, out var v) && long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out long n))
            {
                return n;
            }
        }

        return 0;
    }

    private static bool IsAppEndpoint(string? path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return false;
        }

        int q = path.IndexOf('?');
        string p = q >= 0 ? path[..q] : path;
        return AppEndpointSuffixes.Any(s => p.EndsWith(s, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsPublic(string? address)
    {
        if (!IPAddress.TryParse(address, out var ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6UniqueLocal)
        {
            return false;
        }

        byte[] b = ip.GetAddressBytes();
        return ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
               !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || b[0] == 0);
    }

    private static bool ContainsAny(string? text, params string[] needles)
        => !string.IsNullOrEmpty(text) && needles.Any(n => text.Contains(n, StringComparison.OrdinalIgnoreCase));

    private static long Bucket(DateTimeOffset at, DateTimeOffset origin) => (long)Math.Floor((at - origin) / BurstBucket);

    private static DateTimeOffset BucketStart(long bucket, DateTimeOffset origin) => origin + bucket * BurstBucket;

    private void LoadRuns()
    {
        if (!File.Exists(_runsFile))
        {
            return;
        }

        foreach (string line in File.ReadLines(_runsFile).TakeLast(MaxRunsKept))
        {
            try
            {
                if (AotJson.Deserialize<HuntRunRecord>(line) is { } run)
                {
                    _runs.Add(run);
                }
            }
            catch (System.Text.Json.JsonException)
            {
                _logger.LogWarning("Skipping an unreadable hunt run record in {File}", _runsFile);
            }
        }
    }

    private void Persist(HuntRunRecord record)
    {
        lock (_lock)
        {
            _runs.Add(record);
            if (_runs.Count > MaxRunsKept)
            {
                _runs.RemoveRange(0, _runs.Count - MaxRunsKept);
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_runsFile))!);
                bool created = !File.Exists(_runsFile);
                File.AppendAllText(_runsFile, AotJson.Serialize(record) + "\n");
                if (created)
                {
                    OutboundHttpSecurity.RestrictUnixFilePermissions(_runsFile);
                }
            }
            catch (IOException ex)
            {
                _logger.LogError(ex, "Could not persist hunt run {RunId}", record.Id);
            }
        }
    }
}
