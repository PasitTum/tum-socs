// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Globalization;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Maps Sigma field names (and their common aliases) to <see cref="TumLogEntry"/> properties.
    /// Shared by detection compilation and correlation (group-by / value_count field) so a field name
    /// means the same thing everywhere.
    /// </summary>
    public static class SigmaFieldMap
    {
        /// <summary>Resolves a Sigma field name to a <see cref="TumLogEntry"/> property name.</summary>
        public static bool TryResolve(string? fieldName, out string propertyName)
        {
            propertyName = fieldName?.Trim().ToLowerInvariant() switch
            {
                "eventname" or "event_name" => nameof(TumLogEntry.EventName),
                "payload" or "payloadsanitized" or "commandline" or "message" => nameof(TumLogEntry.PayloadSanitized),
                "clientip" or "client_ip" or "ip" or "src_ip" => nameof(TumLogEntry.ClientIp),
                "requestpath" or "request_path" or "path" or "uri" or "url" => nameof(TumLogEntry.RequestPath),
                "httpmethod" or "http_method" or "method" => nameof(TumLogEntry.HttpMethod),
                "statuscode" or "status_code" or "status" => nameof(TumLogEntry.StatusCode),
                "userid" or "user_id" or "user" or "username" => nameof(TumLogEntry.UserId),
                "severity" => nameof(TumLogEntry.Severity),
                "standardaction" or "action" => nameof(TumLogEntry.StandardAction),
                "applicationname" or "app" => nameof(TumLogEntry.ApplicationName),
                "environment" or "env" => nameof(TumLogEntry.Environment),
                _ => string.Empty
            };

            return propertyName.Length > 0;
        }

        /// <summary>Reads a mapped field as text (null when unset); returns false for unknown fields.</summary>
        public static bool TryGetValue(TumLogEntry entry, string fieldName, out string? value)
        {
            value = null;
            if (!TryResolve(fieldName, out string property))
            {
                return false;
            }

            value = property switch
            {
                nameof(TumLogEntry.EventName) => entry.EventName,
                nameof(TumLogEntry.PayloadSanitized) => entry.PayloadSanitized,
                nameof(TumLogEntry.ClientIp) => entry.ClientIp,
                nameof(TumLogEntry.RequestPath) => entry.RequestPath,
                nameof(TumLogEntry.HttpMethod) => entry.HttpMethod,
                nameof(TumLogEntry.StatusCode) => entry.StatusCode?.ToString(CultureInfo.InvariantCulture),
                nameof(TumLogEntry.UserId) => entry.UserId,
                nameof(TumLogEntry.Severity) => entry.Severity,
                nameof(TumLogEntry.StandardAction) => entry.StandardAction,
                nameof(TumLogEntry.ApplicationName) => entry.ApplicationName,
                nameof(TumLogEntry.Environment) => entry.Environment,
                _ => null
            };
            return true;
        }
    }
}
