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
    private readonly bool _ownsHttpClient;
    private readonly string _serverUrl;
    private readonly string _agentId;
    private readonly string _agentToken;
    private readonly int _maxRetryAttempts;
    private readonly TimeSpan _initialBackoff;

    public SiemServerClient(AgentOptions options, HttpClient? httpClient = null, TimeSpan? initialBackoff = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        _serverUrl = (options.ServerUrl ?? string.Empty).Trim().TrimEnd('/');
        _agentId = (options.AgentId ?? string.Empty).Trim();
        _agentToken = (options.AgentToken ?? string.Empty).Trim();
        _maxRetryAttempts = Math.Clamp(options.MaxRetryAttempts, 0, 10);
        _initialBackoff = initialBackoff ?? TimeSpan.FromMilliseconds(500);

        if (httpClient != null)
        {
            _httpClient = httpClient;
            _ownsHttpClient = false;
        }
        else
        {
            var handler = new SocketsHttpHandler
            {
                // CWE-441 defense: never automatically follow HTTP redirects so X-Agent-Token cannot leak cross-origin.
                AllowAutoRedirect = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };
            _httpClient = new HttpClient(handler, disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(Math.Clamp(options.HttpTimeoutSeconds, 1, 120))
            };
            _ownsHttpClient = true;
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

                using HttpResponseMessage response = await _httpClient.SendAsync(request, cancellationToken).ConfigureAwait(false);
                string responseBody = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                int statusCode = (int)response.StatusCode;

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

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
