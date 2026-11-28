// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using Tum.Siem.Server.Models;

namespace Tum.Siem.Server.Authorization;

/// <summary>
/// Metadata describing a canonical granular RBAC permission.
/// </summary>
public sealed record PermissionDefinition(
    string Code,
    string Module,
    string Label,
    string Description,
    IReadOnlyList<string> DefaultRoles);

/// <summary>
/// Canonical 22-permission granular RBAC catalog, claim type, default role templates,
/// and strict fail-closed permission validation utilities.
/// </summary>
public static class SiemPermissions
{
    public const string ClaimType = "permission";

    public const string RadarRead = "radar:read";
    public const string LogsRead = "logs:read";
    public const string LogsIngest = "logs:ingest";
    public const string IncidentsRead = "incidents:read";
    public const string IncidentsWrite = "incidents:write";
    public const string IncidentsDelete = "incidents:delete";
    public const string RulesRead = "rules:read";
    public const string RulesWrite = "rules:write";
    public const string DecodersRead = "decoders:read";
    public const string PostureRead = "posture:read";
    public const string PostureScan = "posture:scan";
    public const string AgentsRead = "agents:read";
    public const string AgentsManage = "agents:manage";
    public const string AiAnalyze = "ai:analyze";
    public const string AiConfigure = "ai:configure";
    public const string ComplianceRead = "compliance:read";
    public const string ComplianceWrite = "compliance:write";
    public const string AuditRead = "audit:read";
    public const string DeploymentRead = "deployment:read";
    public const string InfraOperate = "infra:operate";
    public const string UsersManage = "users:manage";
    public const string AlertsManage = "alerts:manage";
    public const string SettingsManage = "settings:manage";

    private static readonly string[] AllThreeRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.SocAnalyst,
        AdminUserRoles.ComplianceAuditor
    ];

    private static readonly string[] AdminAndAnalystRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.SocAnalyst
    ];

    private static readonly string[] AdminAndAuditorRoles =
    [
        AdminUserRoles.Administrator,
        AdminUserRoles.ComplianceAuditor
    ];

    private static readonly string[] AdminOnlyRoles =
    [
        AdminUserRoles.Administrator
    ];

    public static IReadOnlyList<PermissionDefinition> Catalog { get; } =
    [
        new(RadarRead, "Radar & Graph", "View Threat Radar & Attack Graph",
            "Read real-time dashboard metrics, threat radar summaries, and correlated attack graphs.", AllThreeRoles),
        new(LogsRead, "Log Explorer", "Query & Inspect Logs",
            "Query tamper-proof logs, view live feeds, inspect dataset catalogs, and verify cryptographic receipts.", AllThreeRoles),
        new(LogsIngest, "Log Ingestion", "Ingest Telemetry & Datasets",
            "Ingest telemetry events, decoded raw log batches, digital receipts, and sample datasets.", AdminAndAnalystRoles),
        new(IncidentsRead, "Incidents", "View Security Incidents",
            "List and inspect security incidents, triage timelines, and findings.", AllThreeRoles),
        new(IncidentsWrite, "Incidents", "Create & Triage Incidents",
            "Create new security incident cases, update status/assignee, and append triage notes.", AdminAndAnalystRoles),
        new(IncidentsDelete, "Incidents", "Delete Security Incidents",
            "Permanently delete security incident records.", AdminOnlyRoles),
        new(RulesRead, "Detection Rules", "View & Sandbox-Test Sigma Rules",
            "Inspect loaded Sigma detection rules and run ephemeral sandbox rule evaluations.", AllThreeRoles),
        new(RulesWrite, "Detection Rules", "Create, Upload, Toggle & Delete Sigma Rules",
            "Register, upload, toggle active state, or delete Sigma detection rules.", AdminOnlyRoles),
        new(DecodersRead, "Log Decoders", "Inspect & Dry-Run Log Decoders",
            "View registered log decoders and run dry-run log parsing with PII preview.", AdminAndAnalystRoles),
        new(PostureRead, "Posture & CVE", "View SCA Posture Baselines",
            "Evaluate live Security Configuration Assessment (SCA) posture controls.", AllThreeRoles),
        new(PostureScan, "Posture & CVE", "Run Live CVE Vulnerability Scans",
            "Correlate software package inventories against live OSV.dev vulnerability feeds.", AdminAndAnalystRoles),
        new(AgentsRead, "Endpoint Agents", "View Endpoint Agents & FIM Telemetry",
            "View enrolled endpoint agent fleet status, passive FIM status, and tampering alerts.", AdminAndAnalystRoles),
        new(AgentsManage, "Endpoint Agents", "Enroll, Revoke & Baseline Endpoint Agents",
            "Enroll or revoke endpoint agents, submit FIM trace events, and register binary SHA-256 baselines.", AdminOnlyRoles),
        new(AiAnalyze, "AI Analyzer", "Run AI Threat Analysis",
            "View masked AI provider status and invoke AI-assisted threat triage.", AdminAndAnalystRoles),
        new(AiConfigure, "AI Analyzer", "Configure & Test AI Providers",
            "Configure BYOM AI provider settings, credentials, and run live connectivity tests.", AdminOnlyRoles),
        new(ComplianceRead, "Compliance", "View Compliance, PDPA & WORM Verification",
            "Inspect compliance policies, PDPA redaction summaries, test redaction rules, and verify WORM chains.", AllThreeRoles),
        new(ComplianceWrite, "Compliance", "Modify Compliance & PDPA Policies",
            "Modify WORM retention policies, auto-PII masking controls, and PDPA rule toggles.", AdminOnlyRoles),
        new(AuditRead, "Compliance", "Read Web Usage Audit Logs",
            "Inspect hash-chained web activity audit logs, login events, and export audit reports.", AdminAndAuditorRoles),
        new(DeploymentRead, "Deployment & Infra", "View Deployment Presets, Nodes & Governor",
            "Generate/download deployment manifests, view cluster host metrics, and inspect sampling governor telemetry.", AdminOnlyRoles),
        new(InfraOperate, "Deployment & Infra", "Operate Infrastructure, Governor & Data Purge",
            "Register nodes, execute host orchestration commands/scaling, configure sampling governor, and purge datasets.", AdminOnlyRoles),
        new(UsersManage, "Administration", "Manage Users & Granular RBAC Permissions",
            "Create, update, deactivate, or delete SIEM operator accounts and assign granular permissions.", AdminOnlyRoles),
        new(AlertsManage, "Administration", "Manage Outbound Alert Channels",
            "View, create, update, delete, and test outbound Discord, Slack, and webhook alert channels.", AdminOnlyRoles),
        new(SettingsManage, "Administration", "Manage System Settings",
            "Inspect and persist runtime SIEM system settings, defense mode, and CORS origins.", AdminOnlyRoles)
    ];

    public static IReadOnlyList<string> AllCodes { get; } = Catalog
        .Select(d => d.Code)
        .ToArray();

    private static readonly Dictionary<string, int> CanonicalOrder = Catalog
        .Select((def, index) => (def.Code, index))
        .ToDictionary(x => x.Code, x => x.index, StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, string> CanonicalCodeMap = Catalog
        .ToDictionary(d => d.Code, d => d.Code, StringComparer.OrdinalIgnoreCase);

    public static IReadOnlyDictionary<string, IReadOnlyList<string>> RoleTemplates { get; } =
        new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
        {
            [AdminUserRoles.Administrator] = BuildRoleTemplate(AdminUserRoles.Administrator),
            [AdminUserRoles.SocAnalyst] = BuildRoleTemplate(AdminUserRoles.SocAnalyst),
            [AdminUserRoles.ComplianceAuditor] = BuildRoleTemplate(AdminUserRoles.ComplianceAuditor)
        };

    private static IReadOnlyList<string> BuildRoleTemplate(string role) =>
        Catalog
            .Where(d => d.DefaultRoles.Contains(role, StringComparer.OrdinalIgnoreCase))
            .Select(d => d.Code)
            .ToArray();

    public static bool IsValidPermission(string? code)
        => !string.IsNullOrWhiteSpace(code) && CanonicalCodeMap.ContainsKey(code.Trim());

    public static IReadOnlyList<string> GetDefaultPermissionsForRole(string? role)
    {
        if (AdminUserRoles.TryNormalize(role, out string canonicalRole) &&
            RoleTemplates.TryGetValue(canonicalRole, out var template))
        {
            return template;
        }

        return RoleTemplates[AdminUserRoles.SocAnalyst];
    }

    /// <summary>
    /// Validates and canonicalizes a list of permission codes, failing closed if any code is unknown or empty.
    /// </summary>
    public static bool TryNormalizePermissions(
        IEnumerable<string>? permissions,
        out IReadOnlyList<string> normalized,
        out IReadOnlyList<string> invalidCodes)
    {
        var validSet = new HashSet<string>(StringComparer.Ordinal);
        var invalidList = new List<string>();

        if (permissions != null)
        {
            foreach (string raw in permissions)
            {
                if (string.IsNullOrWhiteSpace(raw))
                {
                    invalidList.Add(raw ?? string.Empty);
                    continue;
                }

                string trimmed = raw.Trim();
                if (CanonicalCodeMap.TryGetValue(trimmed, out string? canonical))
                {
                    validSet.Add(canonical);
                }
                else
                {
                    invalidList.Add(trimmed);
                }
            }
        }

        if (invalidList.Count > 0)
        {
            normalized = Array.Empty<string>();
            invalidCodes = invalidList.Distinct(StringComparer.Ordinal).ToArray();
            return false;
        }

        normalized = validSet
            .OrderBy(c => CanonicalOrder[c])
            .ToArray();
        invalidCodes = Array.Empty<string>();
        return true;
    }

    /// <summary>
    /// Resolves effective permissions for a persisted/legacy user record.
    /// Legacy records with null/empty permissions automatically inherit canonical defaults for their role.
    /// </summary>
    public static IReadOnlyList<string> ResolveEffectivePermissions(string? role, IReadOnlyList<string>? storedPermissions)
    {
        if (storedPermissions == null || storedPermissions.Count == 0)
        {
            return GetDefaultPermissionsForRole(role);
        }

        var validSet = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in storedPermissions)
        {
            if (!string.IsNullOrWhiteSpace(raw) &&
                CanonicalCodeMap.TryGetValue(raw.Trim(), out string? canonical))
            {
                validSet.Add(canonical);
            }
        }

        if (validSet.Count == 0)
        {
            return GetDefaultPermissionsForRole(role);
        }

        return validSet
            .OrderBy(c => CanonicalOrder[c])
            .ToArray();
    }

    public static PermissionCatalogResponse BuildCatalogResponse() => new()
    {
        Permissions = Catalog
            .Select(d => new PermissionDefinitionDto
            {
                Code = d.Code,
                Module = d.Module,
                Label = d.Label,
                Description = d.Description,
                DefaultRoles = d.DefaultRoles
            })
            .ToArray(),
        RoleTemplates = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            [AdminUserRoles.Administrator] = RoleTemplates[AdminUserRoles.Administrator],
            [AdminUserRoles.SocAnalyst] = RoleTemplates[AdminUserRoles.SocAnalyst],
            [AdminUserRoles.ComplianceAuditor] = RoleTemplates[AdminUserRoles.ComplianceAuditor]
        }
    };
}
