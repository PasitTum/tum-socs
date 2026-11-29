// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Extensions;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Xunit;

namespace Tum.Trust.Security.Tests;

/// <summary>
/// Detection accuracy through the real server: the versioned golden corpus (Fixtures/golden-corpus.jsonl) is replayed
/// over POST /api/logs/ingest and Syslog TCP against the shipped rules/ directory. Every attack must match its rule,
/// no benign entry may match anything, and the WORM chain must stay intact.
/// </summary>
public sealed class GoldenCorpusReplayTests : IAsyncLifetime
{
    private sealed record CorpusEntry(string Id, string Kind, string Channel, string? EventName, string ClientIp, string Payload, string? ExpectRuleId, string? ExpectRule);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "golden_corpus_" + Guid.NewGuid().ToString("N"));
    private WebApplication? _app;
    private HttpClient? _client;
    private int _syslogPort;

    private static string FindRepoPath(string relative)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate) || Directory.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(relative);
    }

    private static List<CorpusEntry> LoadCorpus()
    {
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        return File.ReadLines(FindRepoPath(Path.Combine("tests", "Tum.Log.Tests", "Fixtures", "golden-corpus.jsonl")))
            .Where(l => !string.IsNullOrWhiteSpace(l) && !l.Contains("\"_comment\"", StringComparison.Ordinal))
            .Select(l => JsonSerializer.Deserialize<CorpusEntry>(l, options)!)
            .ToList();
    }

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        _syslogPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Siem:StorageDirectory"] = _dir,
            ["Siem:RulesDirectory"] = FindRepoPath("rules"),
            ["Siem:Syslog:TcpPort"] = _syslogPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Siem:Syslog:BindAddress"] = "127.0.0.1",
            ["Auth:SigningKey"] = "golden-corpus-test-signing-key-32-bytes-minimum!!",
            ["Auth:AdminPassword"] = "GoldenCorpusAdmin!2026"
        });
        builder.Services.AddSiemInfrastructure(builder.Configuration);
        builder.Services.AddMvcCore().AddApplicationPart(typeof(LogsController).Assembly);
        _app = builder.Build();
        _app.UseSiemPipeline();
        await _app.StartAsync();

        _client = new HttpClient { BaseAddress = new Uri(_app.Urls.First()) };
        var login = await _client.PostAsJsonAsync("/api/auth/login", new LoginRequest { Username = "admin", Password = "GoldenCorpusAdmin!2026" });
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        _client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (await login.Content.ReadFromJsonAsync<LoginResponse>())!.Token);
    }

    public async Task DisposeAsync()
    {
        _client?.Dispose();
        if (_app != null)
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }

        try { Directory.Delete(_dir, true); } catch { }
    }

    private IReadOnlyList<string> RulesMatching(TumLogEntry entry)
        => _app!.Services.GetRequiredService<ISigmaRuleEngine>().Evaluate(entry)
            .Where(m => !m.IsCorrelation)
            .Select(m => m.RuleId)
            .ToList();

    [Fact]
    public async Task Golden_Corpus_Attacks_Match_Their_Rules_And_Benign_Traffic_Raises_Nothing()
    {
        var corpus = LoadCorpus();
        Assert.True(corpus.Count(e => e.Kind == "benign") >= 20);
        Assert.True(corpus.Count(e => e.Kind == "attack") >= 15);
        var failures = new List<string>();

        // 1. HTTP ingestion: the pipeline's own verdict (SigmaMatchesCount) plus the rule that fired.
        var storage = _app!.Services.GetRequiredService<ITamperProofLogStorage>();
        foreach (var item in corpus.Where(e => e.Channel == "http"))
        {
            var response = await _client!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                LogId = item.Id,
                EventName = item.EventName ?? "GENERIC.EVENT",
                ClientIp = item.ClientIp,
                PayloadSanitized = item.Payload
            });
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var result = (await response.Content.ReadFromJsonAsync<IngestLogResponse>())!;

            if (item.Kind == "benign" && result.SigmaMatchesCount != 0)
            {
                failures.Add($"{item.Id}: benign entry raised {result.SigmaMatchesCount} Sigma match(es)");
            }

            if (item.Kind == "attack")
            {
                var stored = (await storage.GetRecentEntriesAsync(500)).Single(e => e.LogId == item.Id);
                if (result.SigmaMatchesCount == 0 || !RulesMatching(stored).Contains(item.ExpectRuleId))
                {
                    failures.Add($"{item.Id} ({item.ExpectRule}): expected rule {item.ExpectRuleId} did not fire");
                }
            }
        }

        // 2. Syslog TCP (newline framing): what the listener decoded and sealed is evaluated by the same engine.
        var syslogItems = corpus.Where(e => e.Channel == "syslog").ToList();
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, _syslogPort);
            var stream = tcp.GetStream();
            foreach (var item in syslogItems)
            {
                string line = $"<13>1 {DateTimeOffset.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} {item.ClientIp} replay - - - {item.Payload} cid={item.Id}\n";
                await stream.WriteAsync(Encoding.UTF8.GetBytes(line));
            }

            await stream.FlushAsync();
        }

        var deadline = DateTime.UtcNow.AddSeconds(20);
        Dictionary<string, TumLogEntry> sealedSyslog = new();
        while (DateTime.UtcNow < deadline)
        {
            var recent = await storage.GetRecentEntriesAsync(1000);
            sealedSyslog = syslogItems
                .Select(i => (i.Id, Entry: recent.FirstOrDefault(e => (e.PayloadSanitized ?? string.Empty).Contains($"cid={i.Id}", StringComparison.Ordinal))))
                .Where(p => p.Entry != null)
                .ToDictionary(p => p.Id, p => p.Entry!);
            if (sealedSyslog.Count == syslogItems.Count)
            {
                break;
            }

            await Task.Delay(100);
        }

        Assert.Equal(syslogItems.Count, sealedSyslog.Count);
        foreach (var item in syslogItems)
        {
            var matched = RulesMatching(sealedSyslog[item.Id]);
            if (item.Kind == "benign" && matched.Count > 0)
            {
                failures.Add($"{item.Id}: benign syslog entry matched {string.Join(", ", matched)}");
            }

            if (item.Kind == "attack" && !matched.Contains(item.ExpectRuleId))
            {
                failures.Add($"{item.Id} ({item.ExpectRule}): expected rule {item.ExpectRuleId} did not fire over syslog");
            }
        }

        Assert.True(failures.Count == 0, string.Join(Environment.NewLine, failures));

        // 3. Every corpus entry was sealed into an intact WORM chain.
        var status = await _client!.GetFromJsonAsync<JsonElement>("/api/status");
        Assert.True(status.GetProperty("chainIntact").GetBoolean());
    }

    [Fact]
    public async Task An_Authentication_Failure_Burst_Triggers_The_Correlation_Rule()
    {
        var counts = new List<int>();
        for (int i = 0; i < 10; i++)
        {
            var response = await _client!.PostAsJsonAsync("/api/logs/ingest", new TumLogEntry
            {
                LogId = $"burst-{i}",
                EventName = "AUTH.FAILED",
                ClientIp = "198.51.100.77",
                UserId = "root",
                PayloadSanitized = "sshd: invalid_credentials for root from 198.51.100.77"
            });
            counts.Add((await response.Content.ReadFromJsonAsync<IngestLogResponse>())!.SigmaMatchesCount);
        }

        Assert.All(counts.Take(9), c => Assert.Equal(1, c));   // base rule only
        Assert.True(counts[9] >= 2, $"10th failure: {counts[9]} match(es), expected the burst correlation too");
    }
}
