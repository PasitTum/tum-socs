// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Tum.Siem.Agent.Configuration;
using Tum.Siem.Agent.Models;

namespace Tum.Siem.Agent.Services;

public sealed record SiemPostResult(bool Success, int StatusCode, string? ErrorMessage = null, string? ResponseBody = null);

/// <summary>
/// AOT-safe HTTP client for authenticated communication with Tum.Siem.Server using X-Agent-Token.
/// Applies bounded exponential backoff for transient transport/5xx errors and fails closed immediately on 4xx auth errors.
/// </summary>
public sealed class SiemServerClient : IDisposable
{
    public const string AgentTokenHeaderName = "X-Agent-Token";

    private readonly HttpClient _httpClient;
    private readonly string _serverUrl;
    private readonly string _agentId;
    private readonly string _agentToken;
    private readonly int _maxRetryAttempts;
    private readonly TimeSpan _initialBackoff;

    /// <param name="handler">Optional transport (tests). The caller keeps ownership. Every redirect-capable handler in
    /// its chain is forced to <c>AllowAutoRedirect = false</c> before the first send, so the agent token is never
    /// forwarded to a redirect target. (An injected <see cref="HttpClient"/> is not accepted: its redirect policy
    /// can no longer be changed and .NET re-sends custom headers on redirect.)</param>
    public SiemServerClient(AgentOptions options, HttpMessageHandler? handler = null, TimeSpan? initialBackoff = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        _serverUrl = (options.ServerUrl ?? string.Empty).Trim().TrimEnd('/');
        _agentId = (options.AgentId ?? string.Empty).Trim();
        _agentToken = (options.AgentToken ?? string.Empty).Trim();
        _maxRetryAttempts = Math.Clamp(options.MaxRetryAttempts, 0, 10);
        _initialBackoff = initialBackoff ?? TimeSpan.FromMilliseconds(500);

        bool ownsHandler = handler == null;
        handler ??= new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(2) };
        // CWE-441/CWE-201 defense: never automatically follow HTTP redirects so X-Agent-Token cannot leak cross-origin.
        DisableAutoRedirect(handler);
        _httpClient = new HttpClient(handler, disposeHandler: ownsHandler)
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(options.HttpTimeoutSeconds, 1, 120))
        };
    }

    private static void DisableAutoRedirect(HttpMessageHandler? handler)
    {
        while (handler != null)
        {
            switch (handler)
            {
                case SocketsHttpHandler sockets:
                    sockets.AllowAutoRedirect = false;
                    return;
                case HttpClientHandler legacy:
                    legacy.AllowAutoRedirect = false;
                    return;
                case DelegatingHandler delegating:
                    handler = delegating.InnerHandler;
                    break;
                default:
                    return;
            }
        }
    }

    public Task<SiemPostResult> SendHeartbeatAsync(AgentHeartbeatPayload payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string url = $"{_serverUrl}/api/agents/{Uri.EscapeDataString(_agentId)}/heartbeat";
        return PostJsonWithRetryAsync(url, payload, AgentJsonContext.Default.AgentHeartbeatPayload, cancellationToken);
    }

    public Task<SiemPostResult> SendEventsAsync(IReadOnlyList<AgentEventDto> events, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(events);
        if (events.Count == 0)
        {
            return Task.FromResult(new SiemPostResult(true, (int)HttpStatusCode.OK));
        }

        string url = $"{_serverUrl}/api/agents/{Uri.EscapeDataString(_agentId)}/events";
        var envelope = new AgentEventBatchPayload { Events = events };
        return PostJsonWithRetryAsync(url, envelope, AgentJsonContext.Default.AgentEventBatchPayload, cancellationToken);
    }

    public Task<SiemPostResult> SendInventorySnapshotAsync(AgentInventoryReportPayload payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string url = $"{_serverUrl}/api/agents/{Uri.EscapeDataString(_agentId)}/inventory";
        return PostJsonWithRetryAsync(url, payload, AgentJsonContext.Default.AgentInventoryReportPayload, cancellationToken);
    }

    public Task<SiemPostResult> SendFimSnapshotAsync(AgentFimSnapshotPayload payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string url = $"{_serverUrl}/api/agents/{Uri.EscapeDataString(_agentId)}/fim-snapshot";
        return PostJsonWithRetryAsync(url, payload, AgentJsonContext.Default.AgentFimSnapshotPayload, cancellationToken);
    }

    private async Task<SiemPostResult> PostJsonWithRetryAsync<T>(
        string url,
        T payload,
        JsonTypeInfo<T> jsonTypeInfo,
        CancellationToken cancellationToken)
    {
        string jsonBody = JsonSerializer.Serialize(payload, jsonTypeInfo);

        for (int attempt = 0; attempt <= _maxRetryAttempts; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(jsonBody, Encoding.UTF8, "application/json")
                };
                request.Headers.Add(AgentTokenHeaderName, _agentToken);

                // Headers only: the redirect check below must not wait behind a (possibly stalled) redirect body.
                using HttpResponseMessage response = await _httpClient
                    .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
                int statusCode = (int)response.StatusCode;

                // Fail closed on any redirect: never chase it with the token. Also catch a custom handler that
                // followed one anyway (the final request then targets a different authority than configured).
                // Compare against the URL we asked for: a following handler rewrites request.RequestUri in place.
                string? redirectProblem = DescribeRedirect(response, new Uri(url));
                if (redirectProblem != null)
                {
                    return new SiemPostResult(false, statusCode, redirectProblem);
                }

                // HttpClient.Timeout no longer covers the body after ResponseHeadersRead: bound the read the same way.
                using var bodyTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                if (_httpClient.Timeout != Timeout.InfiniteTimeSpan)
                {
                    bodyTimeout.CancelAfter(_httpClient.Timeout);
                }

                string responseBody = await response.Content.ReadAsStringAsync(bodyTimeout.Token).ConfigureAwait(false);

                if (response.IsSuccessStatusCode)
                {
                    return new SiemPostResult(true, statusCode, null, responseBody);
                }

                // Fail closed immediately on non-transient client/auth errors (400, 401, 403, 404, etc.)
                bool isTransient = statusCode == 408 || statusCode == 429 || statusCode >= 500;
                if (!isTransient || attempt == _maxRetryAttempts)
                {
                    return new SiemPostResult(false, statusCode, $"Server returned HTTP {statusCode}.", responseBody);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                if (attempt == _maxRetryAttempts)
                {
                    return new SiemPostResult(false, 0, ex.Message);
                }
            }

            TimeSpan delay = TimeSpan.FromMilliseconds(_initialBackoff.TotalMilliseconds * Math.Pow(2, attempt));
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }

        return new SiemPostResult(false, 0, "Exhausted retry attempts.");
    }

    private static string? DescribeRedirect(HttpResponseMessage response, Uri? requested)
    {
        int status = (int)response.StatusCode;
        if (status is >= 300 and < 400)
        {
            string target = response.Headers.Location?.ToString() ?? "(no Location)";
            return $"Server answered HTTP {status} redirect to {target}; redirects are refused so the agent token is never re-sent. Point ServerUrl at the final address.";
        }

        Uri? final = response.RequestMessage?.RequestUri;
        if (requested != null && final != null &&
            !string.Equals(requested.GetLeftPart(UriPartial.Authority), final.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
        {
            return $"Request was redirected from {requested.GetLeftPart(UriPartial.Authority)} to {final.GetLeftPart(UriPartial.Authority)}; refusing the response. Use a handler with AllowAutoRedirect = false.";
        }

        return null;
    }

    public void Dispose()
    {
        _httpClient.Dispose();
    }
}
