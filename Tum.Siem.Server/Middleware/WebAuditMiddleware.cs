// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.Extensions.Logging;
using Tum.Siem.Server.Controllers;
using Tum.Siem.Server.Models;
using Tum.Siem.Server.Services;

namespace Tum.Siem.Server.Middleware;

/// <summary>
/// Audit.NET-inspired ASP.NET Core middleware recording user/API web activity around endpoint execution.
/// Never captures Authorization headers, tokens, passwords, or client secrets.
/// </summary>
public sealed class WebAuditMiddleware
{
    public const string AuditActorUsernameKey = "AuditActorUsername";
    public const string AuditActorRoleKey = "AuditActorRole";

    private static readonly HashSet<string> SensitiveQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "code",
        "code_verifier",
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "client_secret",
        "password",
        "secret",
        "api_key",
        "apikey"
    };

    private readonly RequestDelegate _next;
    private readonly ILogger<WebAuditMiddleware> _logger;

    public WebAuditMiddleware(RequestDelegate next, ILogger<WebAuditMiddleware> logger)
    {
        _next = next ?? throw new ArgumentNullException(nameof(next));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public async Task InvokeAsync(HttpContext context, IWebAuditService auditService)
    {
        string path = context.Request.Path.Value ?? "/";
        if (!ShouldAuditPath(path))
        {
            await _next(context).ConfigureAwait(false);
            return;
        }

        var sw = Stopwatch.StartNew();
        string? exceptionType = null;

        try
        {
            await _next(context).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            exceptionType = ex.GetType().Name;
            throw;
        }
        finally
        {
            sw.Stop();
            try
            {
                WebAuditEventRecord entry = BuildAuditRecord(context, path, sw.Elapsed.TotalMilliseconds, exceptionType);
                await auditService.RecordAsync(entry, context.RequestAborted).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Ignore client disconnect during audit flush
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "WebAuditMiddleware failed recording request '{Method} {Path}'.", context.Request.Method, path);
            }
        }
    }

    internal static bool ShouldAuditPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        if (path.Equals("/health", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return path.StartsWith("/api/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase) ||
               path.StartsWith("/.well-known/", StringComparison.OrdinalIgnoreCase);
    }

    private static WebAuditEventRecord BuildAuditRecord(
        HttpContext context,
        string path,
        double durationMs,
        string? exceptionType)
    {
        var (username, userRole, authScheme) = ResolveActor(context, path);
        var descriptor = context.GetEndpoint()?.Metadata.GetMetadata<ControllerActionDescriptor>();
        string method = (context.Request.Method ?? "GET").ToUpperInvariant();
        int statusCode = context.Response?.StatusCode ?? 0;
        if (statusCode == 0 && exceptionType != null)
        {
            statusCode = StatusCodes.Status500InternalServerError;
        }

        string outcome = statusCode switch
        {
            401 or 403 => WebAuditOutcomes.Denied,
            >= 500 => WebAuditOutcomes.ServerError,
            >= 400 => WebAuditOutcomes.ClientError,
            _ => WebAuditOutcomes.Success
        };

        string category = ClassifyCategory(path);
        string eventType = ClassifyEventType(method, path, statusCode);
        string? maskedQuery = MaskQueryString(context.Request.QueryString);

        string clientIp = context.Connection?.RemoteIpAddress?.ToString() ?? "unknown";
        string? userAgent = context.Request.Headers.UserAgent.FirstOrDefault();
        if (!string.IsNullOrEmpty(userAgent) && userAgent.Length > 200)
        {
            userAgent = userAgent[..200];
        }

        string summary = $"{method} {path} -> HTTP {statusCode} ({durationMs:F1}ms)";

        return new WebAuditEventRecord
        {
            EventType = eventType,
            Username = username,
            UserRole = userRole,
            AuthScheme = authScheme,
            HttpMethod = method,
            RequestPath = path,
            QueryStringMasked = maskedQuery,
            ControllerName = descriptor?.ControllerName,
            ActionName = descriptor?.ActionName,
            ActionCategory = category,
            ActionSummary = summary,
            StatusCode = statusCode,
            DurationMs = Math.Round(durationMs, 2),
            ClientIp = clientIp,
            UserAgent = userAgent,
            TraceId = context.TraceIdentifier ?? string.Empty,
            Outcome = outcome,
            ExceptionType = exceptionType
        };
    }

    private static (string Username, string? Role, string AuthScheme) ResolveActor(HttpContext context, string path)
    {
        if (context.Items.TryGetValue(AuditActorUsernameKey, out object? itemUser) &&
            itemUser is string actorName &&
            !string.IsNullOrWhiteSpace(actorName))
        {
            string? actorRole = context.Items.TryGetValue(AuditActorRoleKey, out object? itemRole)
                ? itemRole as string
                : null;
            string scheme = path.Contains("/oidc/", StringComparison.OrdinalIgnoreCase) ? "OIDC-SSO" : "LocalAuth";
            return (actorName, actorRole, scheme);
        }

        ClaimsPrincipal? user = context.User;
        if (user?.Identity?.IsAuthenticated == true)
        {
            string name = user.Identity.Name
                ?? user.FindFirst("preferred_username")?.Value
                ?? user.FindFirst(ClaimTypes.Name)?.Value
                ?? user.FindFirst("sub")?.Value
                ?? "authenticated-user";
            string? role = user.FindFirst(ClaimTypes.Role)?.Value ?? user.FindFirst("role")?.Value;
            string scheme = user.Identity.AuthenticationType ?? "Bearer";
            return (name, role, scheme);
        }

        if (!string.IsNullOrWhiteSpace(context.Request.Headers[AgentsController.AgentTokenHeaderName].FirstOrDefault()))
        {
            string? agentId = ExtractAgentIdFromPath(path);
            return (agentId ?? "endpoint-agent", "EndpointAgent", AgentsController.AgentTokenHeaderName);
        }

        return ("anonymous", null, "Anonymous");
    }

    private static string? ExtractAgentIdFromPath(string path)
    {
        const string prefix = "/api/agents/";
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string rest = path[prefix.Length..];
        int slash = rest.IndexOf('/');
        string segment = slash >= 0 ? rest[..slash] : rest;
        return string.IsNullOrWhiteSpace(segment) ? null : $"agent:{segment}";
    }

    private static string? MaskQueryString(QueryString qs)
    {
        if (!qs.HasValue || string.IsNullOrWhiteSpace(qs.Value))
        {
            return null;
        }

        string raw = qs.Value.TrimStart('?');
        string[] parts = raw.Split('&', StringSplitOptions.RemoveEmptyEntries);
        var masked = new List<string>(parts.Length);
        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq < 0)
            {
                masked.Add(part);
                continue;
            }

            string key = part[..eq];
            string decodedKey = Uri.UnescapeDataString(key);
            if (SensitiveQueryKeys.Contains(decodedKey))
            {
                masked.Add($"{key}=[REDACTED]");
            }
            else
            {
                masked.Add(part);
            }
        }

        return "?" + string.Join("&", masked);
    }

    private static string ClassifyCategory(string path)
    {
        if (path.StartsWith("/api/auth/oidc", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/oauth2/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/.well-known/", StringComparison.OrdinalIgnoreCase))
        {
            return "OAuth2AndOidc";
        }

        if (path.StartsWith("/api/auth/", StringComparison.OrdinalIgnoreCase)) return "Authentication";
        if (path.StartsWith("/api/users", StringComparison.OrdinalIgnoreCase)) return "UsersAndRbac";
        if (path.StartsWith("/api/settings", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/alerts", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/ai", StringComparison.OrdinalIgnoreCase)) return "SettingsAndAi";
        if (path.StartsWith("/api/sigma", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/decoders", StringComparison.OrdinalIgnoreCase)) return "DetectionAndRules";
        if (path.StartsWith("/api/incidents", StringComparison.OrdinalIgnoreCase)) return "Incidents";
        if (path.StartsWith("/api/agents", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/agent-groups", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/fim", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/ebpf", StringComparison.OrdinalIgnoreCase)) return "EndpointsAndFim";
        if (path.StartsWith("/api/posture", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/vulnerabilities", StringComparison.OrdinalIgnoreCase)) return "PostureAndCve";
        if (path.StartsWith("/api/audit", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/compliance", StringComparison.OrdinalIgnoreCase)) return "ComplianceAndAudit";
        if (path.StartsWith("/api/deployment", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/infra", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/api/governor", StringComparison.OrdinalIgnoreCase)) return "Infrastructure";
        return "LogsAndDashboard";
    }

    private static string ClassifyEventType(string method, string path, int statusCode)
    {
        if (statusCode is 401 or 403)
        {
            return "AUTH_DENIED";
        }

        if (path.Equals("/api/auth/login", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/oauth2/token", StringComparison.OrdinalIgnoreCase))
        {
            return statusCode is >= 200 and < 300 ? "AUTH_LOGIN" : "AUTH_LOGIN_FAILED";
        }

        if (path.Equals("/api/auth/logout", StringComparison.OrdinalIgnoreCase) ||
            path.Equals("/oauth2/revoke", StringComparison.OrdinalIgnoreCase))
        {
            return "AUTH_LOGOUT";
        }

        if (path.Equals("/api/auth/oidc/callback", StringComparison.OrdinalIgnoreCase))
        {
            return statusCode is >= 200 and < 400 ? "OIDC_SSO_CALLBACK" : "OIDC_SSO_FAILED";
        }

        return method is "POST" or "PUT" or "PATCH" or "DELETE"
            ? "WEB_API_MUTATION"
            : "WEB_API_READ";
    }
}
