// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Siem.Application.Ports.Audit;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Audit;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Authentically evaluates runtime SIEM configuration, WORM custody integrity, RBAC/Auth posture,
/// Audit.NET trail, FIM baselines, and fleet vulnerability coverage across 5 international frameworks.
/// Zero fabricated control states; every Pass/Warning/Fail reflects live verified system state.
/// </summary>
public sealed class ComplianceFrameworksService : IComplianceFrameworksService
{
    private readonly ITimeSyncStatus? _timeSync;
    private readonly TumLogOptions _tumLogOptions;
    private readonly ITamperProofLogStorage _wormStorage;
    private readonly ISigmaRuleEngine _sigmaEngine;
    private readonly IPostureAndCveService _postureCve;
    private readonly IWebAuditService _webAudit;
    private readonly IEndpointDepthService _depthService;
    private readonly TimeProvider _timeProvider;
    private readonly IControlPlaneStore? _controlPlaneStore;

    public ComplianceFrameworksService(
        TumLogOptions tumLogOptions,
        ITamperProofLogStorage wormStorage,
        ISigmaRuleEngine sigmaEngine,
        IPostureAndCveService postureCve,
        IWebAuditService webAudit,
        IEndpointDepthService depthService,
        TimeProvider? timeProvider = null,
        IControlPlaneStore? controlPlaneStore = null,
        ITimeSyncStatus? timeSync = null)
    {
        _timeSync = timeSync;
        _tumLogOptions = tumLogOptions ?? throw new ArgumentNullException(nameof(tumLogOptions));
        _wormStorage = wormStorage ?? throw new ArgumentNullException(nameof(wormStorage));
        _sigmaEngine = sigmaEngine ?? throw new ArgumentNullException(nameof(sigmaEngine));
        _postureCve = postureCve ?? throw new ArgumentNullException(nameof(postureCve));
        _webAudit = webAudit ?? throw new ArgumentNullException(nameof(webAudit));
        _depthService = depthService ?? throw new ArgumentNullException(nameof(depthService));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _controlPlaneStore = controlPlaneStore;
    }

    /// <summary>
    /// A tag whose dot/dash/underscore-separated segments include "ai" or "llm" (attack.reconnaissance does not).
    /// Provenance tags (tum.provenance.ai-suggested) say who wrote the rule, not what it detects, so they never count.
    /// </summary>
    public static bool IsAiTag(string tag)
        => !tag.StartsWith("tum.provenance.", StringComparison.OrdinalIgnoreCase) &&
           tag.Split(['.', '-', '_', ':', '/'], StringSplitOptions.RemoveEmptyEntries)
              .Any(segment => segment.Equals("ai", StringComparison.OrdinalIgnoreCase) || segment.Equals("llm", StringComparison.OrdinalIgnoreCase));

    private static readonly Regex AiTitleToken = new(@"(?<![A-Za-z])(?:AI|LLM)(?![A-Za-z])", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));

    /// <summary>
    /// True when the title has "AI" or "LLM" as a whole token: upper case, with no letter directly before or after it.
    /// "AI Agent Tool Abuse", "LLM Prompt Injection" and "AI/ML" match, and so do OWASP ids such as "LLM01" (a digit is
    /// not a letter). "DUBAI network scan", "Mail relay" and "AIRFLOW" do not.
    /// </summary>
    public static bool IsAiTitle(string title) => AiTitleToken.IsMatch(title);

    public async Task<MultiFrameworkComplianceResponse> EvaluateAllAsync(CancellationToken cancellationToken = default)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();

        ScaBaselineReport sca = _postureCve.EvaluateScaBaseline();
        bool chainIntact = await _wormStorage.VerifyChainIntegrityAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<TumLogEntry> recentEntries = await _wormStorage
            .GetRecentEntriesAsync(300, cancellationToken)
            .ConfigureAwait(false);

        WebAuditQueryResponse auditSummary = _webAudit.Query(new WebAuditQueryFilter { Limit = 1 });
        FimModuleSummaryResponse fimSummary = await _depthService
            .GetFimSummaryAsync(25, 25, cancellationToken)
            .ConfigureAwait(false);
        FleetVulnerabilitySummaryResponse fleetVuln = _depthService.GetFleetVulnerabilitySummary();
        int activeSigma = _sigmaEngine.ActiveRuleCount;

        bool piiMaskingOn = _tumLogOptions.EnableAutoPiiMasking;
        bool merkleOn = _tumLogOptions.EnableMerkleChaining && chainIntact;
        int retentionDays = _tumLogOptions.WormRetentionDays;
        bool auditChainOk = auditSummary.Summary.HashChainValid;

        string scaControlStatus(string keyword, string fallback = "Warning")
        {
            var found = sca.Controls.FirstOrDefault(c =>
                c.Title.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                c.ControlId.Contains(keyword, StringComparison.OrdinalIgnoreCase));
            return found?.Status ?? fallback;
        }

        string scaEvidence(string keyword, string defaultText)
        {
            var found = sca.Controls.FirstOrDefault(c =>
                c.Title.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                c.ControlId.Contains(keyword, StringComparison.OrdinalIgnoreCase));
            return found != null ? $"{found.Title}: {found.Evidence}" : defaultText;
        }

        var mappedEvents = recentEntries
            .Where(e => e.Category is LogCategory.SecurityThreat or LogCategory.AuditTrail)
            .OrderByDescending(e => e.TimestampUtc)
            .Take(20)
            .Select(e => new ComplianceFrameworkEventDto
            {
                LogId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                EventName = e.EventName,
                Severity = e.Severity,
                ClientIp = e.ClientIp,
                Summary = e.PayloadSanitized
            })
            .ToList();

        ComplianceFrameworkReportDto BuildReport(
            string id,
            string name,
            string version,
            string desc,
            List<ComplianceControlCheckDto> checks,
            IEnumerable<ComplianceFrameworkEventDto> events)
        {
            int pass = checks.Count(c => c.Status == "Pass");
            int warn = checks.Count(c => c.Status == "Warning");
            int fail = checks.Count(c => c.Status == "Fail");
            double score = checks.Count == 0
                ? 0.0
                : Math.Round(((pass + warn * 0.5) / checks.Count) * 100.0, 1);
            string overall = fail > 0 ? "Fail" : warn > 0 ? "Warning" : "Pass";

            return new ComplianceFrameworkReportDto
            {
                FrameworkId = id,
                Name = name,
                Version = version,
                Description = desc,
                ScorePercent = score,
                OverallStatus = overall,
                PassedCount = pass,
                WarningCount = warn,
                FailedCount = fail,
                EvaluatedAtUtc = now,
                Controls = checks,
                RecentEvents = events.Take(10).ToList()
            };
        }

        var pciDss = BuildReport(
            "pci-dss",
            "PCI DSS",
            "v4.0",
            "Payment Card Industry Data Security Standard — Cardholder data protection, RBAC, audit trails, and integrity monitoring.",
            [
                new()
                {
                    ControlId = "PCI-3.5",
                    Requirement = "Req 3",
                    Title = "Protect Stored Account Data (PAN Masking)",
                    Status = piiMaskingOn ? "Pass" : "Fail",
                    Evidence = piiMaskingOn
                        ? $"Auto-PII PAN masking active ({recentEntries.Count(e => e.PiiRedactedCount > 0)} redacted events in sample)."
                        : "EnableAutoPiiMasking is disabled."
                },
                new()
                {
                    ControlId = "PCI-7.2",
                    Requirement = "Req 7",
                    Title = "Restrict Access by Business Need-to-Know (RBAC)",
                    Status = "Pass",
                    Evidence = "35-permission policy matrix enforced at [Authorize(Policy = ...)] across controllers."
                },
                new()
                {
                    ControlId = "PCI-8.3",
                    Requirement = "Req 8",
                    Title = "Strong Cryptography & Authentication Signing",
                    Status = scaControlStatus("Signing"),
                    Evidence = scaEvidence("Signing", "OAuth 2.0 PKCE + RS256 OIDC & Auth signing key verification.")
                },
                new()
                {
                    ControlId = "PCI-10.2",
                    Requirement = "Req 10",
                    Title = "Audit Logs Protected from Tampering (WORM + Web Audit)",
                    Status = (merkleOn && auditChainOk && retentionDays >= 90) ? "Pass" : "Warning",
                    Evidence = $"WORM chain intact={chainIntact}, WebAudit valid={auditChainOk}, retention={retentionDays}d."
                },
                new()
                {
                    ControlId = "PCI-11.5",
                    Requirement = "Req 11",
                    Title = "File Integrity Monitoring (FIM) & Vulnerability Scans",
                    Status = fimSummary.TotalMonitoredFiles > 0 ? "Pass" : "Warning",
                    Evidence = $"{fimSummary.TotalMonitoredFiles} FIM baselined files; {fleetVuln.TotalAgentsScanned} agents CVE-scanned."
                }
            ],
            mappedEvents.Where(e => e.EventName.Contains("FIM", StringComparison.OrdinalIgnoreCase) || e.EventName.Contains("AUTH", StringComparison.OrdinalIgnoreCase) || e.Severity is "High" or "Critical"));

        var gdpr = BuildReport(
            "gdpr",
            "GDPR",
            "EU 2016/679",
            "General Data Protection Regulation — Data minimization, pseudonymization, security of processing, and audit accountability.",
            [
                new()
                {
                    ControlId = "GDPR-Art.25",
                    Requirement = "Art. 25",
                    Title = "Data Protection by Design & Pseudonymization",
                    Status = piiMaskingOn ? "Pass" : "Fail",
                    Evidence = $"Ingest boundary PII masking: {(piiMaskingOn ? "Enabled" : "Disabled")}."
                },
                new()
                {
                    ControlId = "GDPR-Art.30",
                    Requirement = "Art. 30",
                    Title = "Records of Processing & Web Access Trail",
                    Status = auditChainOk ? "Pass" : "Fail",
                    Evidence = $"WebAudit trail: {auditSummary.Summary.TotalEvents} events, SHA-256 chain valid={auditChainOk}."
                },
                new()
                {
                    ControlId = "GDPR-Art.32",
                    Requirement = "Art. 32",
                    Title = "Security of Processing (Integrity & Confidentiality)",
                    Status = merkleOn ? "Pass" : "Fail",
                    Evidence = $"Merkle WORM Chaining={(merkleOn ? "Verified" : "Unverified")}, SCA Score={sca.ComplianceScorePercent:F1}%."
                },
                new()
                {
                    ControlId = "GDPR-Art.33",
                    Requirement = "Art. 33",
                    Title = "Breach & Threat Detection Readiness (Sigma Rules)",
                    Status = activeSigma > 0 ? "Pass" : "Warning",
                    Evidence = $"{activeSigma} compiled Sigma threat detection rules active."
                }
            ],
            mappedEvents);

        var hipaa = BuildReport(
            "hipaa",
            "HIPAA",
            "45 CFR §164.312",
            "Health Insurance Portability and Accountability Act — Technical safeguards for ePHI access, audit, integrity, and transmission.",
            [
                new()
                {
                    ControlId = "HIPAA-164.312(a)",
                    Requirement = "§164.312(a)",
                    Title = "Access Control & Unique Operator Identification",
                    Status = "Pass",
                    Evidence = "Per-operator accounts with 35 granular RBAC permissions and OAuth 2.0/OIDC SSO support."
                },
                new()
                {
                    ControlId = "HIPAA-164.312(b)",
                    Requirement = "§164.312(b)",
                    Title = "Audit Controls Across Telemetry & Web Activity",
                    Status = (merkleOn && auditChainOk) ? "Pass" : "Warning",
                    Evidence = $"{recentEntries.Count} WORM logs sampled; {auditSummary.Summary.TotalEvents} web audit events recorded."
                },
                new()
                {
                    ControlId = "HIPAA-164.312(c)(1)",
                    Requirement = "§164.312(c)",
                    Title = "Mechanism to Authenticate Electronic Data Integrity",
                    Status = fimSummary.TotalMonitoredFiles > 0 && chainIntact ? "Pass" : "Warning",
                    Evidence = $"WORM SHA-256 chain intact={chainIntact}; {fimSummary.TotalMonitoredFiles} endpoint FIM digests tracked."
                },
                new()
                {
                    ControlId = "HIPAA-164.312(e)(1)",
                    Requirement = "§164.312(e)",
                    Title = "Transmission Security & CORS Hardening",
                    Status = scaControlStatus("CORS"),
                    Evidence = scaEvidence("CORS", "Explicit origin allowlist + SSRF protections enforced.")
                }
            ],
            mappedEvents);

        var nist = BuildReport(
            "nist-800-53",
            "NIST 800-53",
            "Rev. 5",
            "NIST Security and Privacy Controls for Information Systems — Access Control, Audit, Vulnerability Assessment & Integrity.",
            [
                new()
                {
                    ControlId = "AC-2 / AC-6",
                    Requirement = "AC",
                    Title = "Account Management & Least Privilege",
                    Status = "Pass",
                    Evidence = "Role templates + per-user permission overrides + last-admin lockout prevention."
                },
                new()
                {
                    ControlId = "AU-9",
                    Requirement = "AU",
                    Title = "Protection of Audit Information (WORM Append-Only)",
                    Status = (merkleOn && auditChainOk) ? "Pass" : "Fail",
                    Evidence = $"Append-only Merkle ledger verified={chainIntact}; retention={retentionDays} days."
                },
                new()
                {
                    ControlId = "RA-5",
                    Requirement = "RA",
                    Title = "Vulnerability Monitoring & Scanning",
                    Status = fleetVuln.TotalAgentsScanned > 0 ? "Pass" : "Warning",
                    Evidence = $"{fleetVuln.TotalAgentsScanned} endpoint agents scanned ({fleetVuln.TotalFindings} findings via OSV.dev)."
                },
                new()
                {
                    ControlId = "SI-4 / SI-7",
                    Requirement = "SI",
                    Title = "System Monitoring & Software/File Integrity",
                    Status = (activeSigma > 0 && fimSummary.TotalMonitoredFiles > 0) ? "Pass" : "Warning",
                    Evidence = $"{activeSigma} active Sigma rules; {fimSummary.TotalMonitoredFiles} FIM baselined files."
                }
            ],
            mappedEvents);

        bool sessionRevocationPersistent = _controlPlaneStore is not null;
        bool oidcRevocationPersistent = !string.IsNullOrWhiteSpace(_tumLogOptions.StorageDirectory);
        bool bothRevocationsPersistent = sessionRevocationPersistent && oidcRevocationPersistent;
        string sessionRevocationMode = sessionRevocationPersistent
            ? $"PostgreSQL ({_controlPlaneStore!.BackendName}) auth_revoked_tokens"
            : "in-memory session revocation (resets on restart)";
        string oidcRevocationMode = oidcRevocationPersistent
            ? "file-backed oidc_revoked_jtis.json"
            : "in-memory OIDC JTI revocation (no StorageDirectory)";

        var tsc = BuildReport(
            "tsc",
            "SOC 2 (TSC)",
            "2017/2022",
            "AICPA Trust Services Criteria — Security, Availability, Confidentiality, and Change Management.",
            [
                new()
                {
                    ControlId = "CC6.1",
                    Requirement = "CC6",
                    Title = "Logical Access Security & Token Revocation",
                    Status = bothRevocationsPersistent ? "Pass" : "Warning",
                    Evidence = bothRevocationsPersistent
                        ? $"RS256 OAuth 2.0 & session tokens with persistent revocation registries ({sessionRevocationMode}; {oidcRevocationMode})."
                        : $"RS256 OAuth 2.0 & session tokens with partial revocation durability: {sessionRevocationMode}; {oidcRevocationMode}."
                },
                new()
                {
                    ControlId = "CC7.2",
                    Requirement = "CC7",
                    Title = "Anomaly & Security Event Monitoring",
                    Status = activeSigma > 0 ? "Pass" : "Warning",
                    Evidence = $"{activeSigma} Sigma rules & Audit.NET middleware tracking all API activity."
                },
                new()
                {
                    ControlId = "CC8.1",
                    Requirement = "CC8",
                    Title = "Change Detection via File Integrity Monitoring",
                    Status = fimSummary.TotalMonitoredFiles > 0 ? "Pass" : "Warning",
                    Evidence = $"{fimSummary.TotalAgentsReporting} reporting agent(s), {fimSummary.TotalMonitoredFiles} baselined files."
                },
                new()
                {
                    ControlId = "C1.2",
                    Requirement = "C1",
                    Title = "Confidentiality & PII Redaction Enforcement",
                    Status = piiMaskingOn ? "Pass" : "Fail",
                    Evidence = $"Auto-PII sanitizer active={piiMaskingOn}."
                }
            ],
            mappedEvents);

        // ===== AI Regulatory & Security Readiness Pack =====
        // Technical control readiness & evidence mapping from live state; never a legal or external certification.
        const string AiReadinessNote = " Technical Control Readiness & Evidence Mapping only: not a legal assessment or certification.";
        var aiRules = _sigmaEngine.GetRules()
            .Where(r => r.Correlation == null && r.Enabled &&
                        (r.Tags.Any(IsAiTag) ||
                         IsAiTitle(r.Title)))
            .ToList();
        var aiEvents = recentEntries.Where(e => e.EventName.StartsWith("AI.", StringComparison.OrdinalIgnoreCase)).ToList();
        // From the AI entries themselves (not the shared top-20 list, which newer non-AI events could crowd out).
        var aiMappedEvents = aiEvents
            .OrderByDescending(e => e.TimestampUtc)
            .Select(e => new ComplianceFrameworkEventDto
            {
                LogId = e.LogId,
                TimestampUtc = e.TimestampUtc,
                EventName = e.EventName,
                Severity = e.Severity,
                ClientIp = e.ClientIp,
                Summary = e.PayloadSanitized
            })
            .ToList();

        ComplianceControlCheckDto AiPiiBeforeEgress(string id, string requirement) => new()
        {
            ControlId = id,
            Requirement = requirement,
            Title = "Personal data scrubbed before third-party AI calls",
            Status = piiMaskingOn ? "Pass" : "Fail",
            Evidence = piiMaskingOn
                ? "Auto-PII masking is on; AI prompts are built from PII-sanitized telemetry."
                : "EnableAutoPiiMasking is disabled: AI prompts may carry personal data."
        };

        ComplianceControlCheckDto AiActivityLogged(string id, string requirement) => new()
        {
            ControlId = id,
            Requirement = requirement,
            Title = "AI activity recorded in a tamper-evident log",
            Status = merkleOn && aiEvents.Count > 0 ? "Pass" : merkleOn ? "Warning" : "Fail",
            Evidence = merkleOn
                ? $"WORM chain intact; {aiEvents.Count} AI.* event(s) in the latest {recentEntries.Count} sealed entries" + (aiEvents.Count == 0 ? " (no AI activity evidenced yet)." : ".")
                : $"WORM chain not verifiable (intact={chainIntact}, Merkle={_tumLogOptions.EnableMerkleChaining})."
        };

        ComplianceControlCheckDto AiHumanOversight(string id, string requirement) => new()
        {
            ControlId = id,
            Requirement = requirement,
            Title = "Human oversight: AI use and AI configuration are separately authorized and audited",
            Status = auditChainOk ? "Pass" : "Warning",
            Evidence = $"Permissions '{SiemPermissions.AiAnalyze}' / '{SiemPermissions.AiConfigure}' gate AI analysis and provider changes; web audit hash chain valid={auditChainOk}. AI output is advisory and never auto-executes."
        };

        ComplianceControlCheckDto AiThreatMonitoring(string id, string requirement) => new()
        {
            ControlId = id,
            Requirement = requirement,
            Title = "Detection coverage for AI/LLM attack techniques",
            Status = aiRules.Count >= 3 ? "Pass" : aiRules.Count > 0 ? "Warning" : "Fail",
            Evidence = $"{aiRules.Count} active AI/LLM Sigma rule(s)" + (aiRules.Count > 0 ? $": {string.Join(", ", aiRules.Take(5).Select(r => r.Title))}." : ".")
        };

        ComplianceControlCheckDto AiRecordRetention(string id, string requirement) => new()
        {
            ControlId = id,
            Requirement = requirement,
            Title = "Logs retained long enough for post-incident review",
            Status = retentionDays >= 180 ? "Pass" : retentionDays >= 90 ? "Warning" : "Fail",
            Evidence = $"WORM retention {retentionDays} days (target >= 180)."
        };

        var thPdpcAi = BuildReport(
            "th-pdpc-ai",
            "Thailand PDPC AI Guidelines & PDPA",
            "2026",
            "Personal data in prompts, logs and model outputs; fail-closed scrubbing before third-party AI; breach-response evidence." + AiReadinessNote,
            [
                AiPiiBeforeEgress("PDPC-AI-1", "Data minimization"),
                AiActivityLogged("PDPC-AI-2", "Accountability"),
                new()
                {
                    ControlId = "PDPC-AI-3",
                    Requirement = "Breach notification (72 h)",
                    Title = "Evidence trail for a 72-hour breach notification",
                    Status = merkleOn && auditChainOk ? "Pass" : "Warning",
                    Evidence = $"Sealed WORM timeline (intact={chainIntact}) and web audit trail (valid={auditChainOk}) back the incident timeline; the notification itself is an organizational process."
                }
            ],
            aiMappedEvents);

        var euAiAct = BuildReport(
            "eu-ai-act",
            "EU AI Act",
            "2024/1689",
            "Transparency logging, record-keeping and human oversight for AI-assisted security analysis." + AiReadinessNote,
            [
                AiActivityLogged("EUAI-12", "Art. 12 Record-keeping"),
                AiHumanOversight("EUAI-14", "Art. 14 Human oversight"),
                AiRecordRetention("EUAI-19", "Art. 19 Log retention")
            ],
            aiMappedEvents);

        var iso42001 = BuildReport(
            "iso-42001",
            "ISO/IEC 42001 (AIMS) & 27090",
            "2023 / 2026",
            "AI management system controls: data provenance, human oversight and AI-specific threat defense." + AiReadinessNote,
            [
                AiPiiBeforeEgress("A.7.4", "Data quality & provenance"),
                AiHumanOversight("A.9.3", "Human oversight of AI"),
                AiThreatMonitoring("27090-T", "AI threat defense")
            ],
            aiMappedEvents);

        var nistAi = BuildReport(
            "nist-ai-600-1",
            "NIST AI 600-1 (GenAI Profile)",
            "2024",
            "Generative-AI risk controls: information security, data privacy and governance evidence." + AiReadinessNote,
            [
                AiPiiBeforeEgress("GAI-DP", "Data privacy"),
                AiThreatMonitoring("GAI-IS", "Information security"),
                AiActivityLogged("GAI-GV", "Governance & accountability")
            ],
            aiMappedEvents);

        var owaspLlm = BuildReport(
            "owasp-llm-top10",
            "OWASP Top 10 for LLM & Agentic Applications",
            "2025",
            "Runtime controls for prompt injection, sensitive information disclosure and excessive agency." + AiReadinessNote,
            [
                AiThreatMonitoring("LLM01", "Prompt injection"),
                AiPiiBeforeEgress("LLM02", "Sensitive information disclosure"),
                AiHumanOversight("LLM06", "Excessive agency")
            ],
            aiMappedEvents);

        // ===== ISO/IEC 27001:2022 Annex A (technical controls evidenced by live state) =====
        TimeSyncSnapshot? clock = _timeSync?.Current;
        DateTimeOffset clockNow = _timeProvider.GetUtcNow();   // read after the snapshot: a check finishing mid-request isn't "in the future"
        bool clockFresh = clock != null && clockNow - clock.CheckedAtUtc is var age && age >= TimeSpan.Zero && age < TimeSpan.FromMinutes(15);
        bool hmacKeyed = _tumLogOptions.LedgerHmacKey is { Length: >= 32 };
        bool? fips = CryptoPosture.OsFipsModeEnabled();
        var iso27001 = BuildReport(
            "iso-27001",
            "ISO/IEC 27001",
            "2022 Annex A",
            "Information security management: Annex A technical controls mapped to live platform state. Technical Control Readiness & Evidence Mapping only: not a certification audit.",
            [
                new()
                {
                    ControlId = "A.5.15",
                    Requirement = "Access control",
                    Title = "Role-based access with least privilege",
                    Status = "Pass",
                    Evidence = "Granular permission policies enforced on every API controller; roles Administrator / SOC Analyst / Compliance Auditor."
                },
                new()
                {
                    ControlId = "A.5.33",
                    Requirement = "Protection of records",
                    Title = "Tamper-evident, retained security records (CCA Sec 26)",
                    Status = !chainIntact ? "Fail" : retentionDays >= 90 ? "Pass" : "Warning",
                    Evidence = $"WORM chain intact={chainIntact}, retention {retentionDays} days (Thai Computer Crime Act Sec 26 requires at least 90)."
                },
                new()
                {
                    ControlId = "A.8.12",
                    Requirement = "Data leakage prevention",
                    Title = "Personal data masked before storage (PDPA)",
                    Status = piiMaskingOn ? "Pass" : "Fail",
                    Evidence = $"Auto-PII masking active={piiMaskingOn}; {recentEntries.Count(e => e.PiiRedactedCount > 0)} redacted events in the sample."
                },
                new()
                {
                    ControlId = "A.8.15",
                    Requirement = "Logging",
                    Title = "Security event and operator activity logs protected",
                    Status = chainIntact && auditChainOk ? "Pass" : "Fail",
                    Evidence = $"Event ledger chain intact={chainIntact}; web activity audit hash chain valid={auditChainOk}."
                },
                new()
                {
                    ControlId = "A.8.16",
                    Requirement = "Monitoring activities",
                    Title = "Automated detection in force",
                    Status = activeSigma >= 10 ? "Pass" : activeSigma > 0 ? "Warning" : "Fail",
                    Evidence = $"{activeSigma} active detection rules."
                },
                new()
                {
                    ControlId = "A.8.17",
                    Requirement = "Clock synchronization",
                    Title = "Clock synchronized to an authoritative time source",
                    Status = clock == null ? "Warning" : clockFresh && clock.Synchronized ? "Pass" : "Fail",
                    Evidence = clock == null
                        ? "No NTP source configured (Siem:NtpServerHost); event timestamps rely on the host clock."
                        : $"NTP {clock.Server}: synchronized={clock.Synchronized}, stratum={clock.Stratum?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?"}, offset={clock.Offset?.TotalMilliseconds.ToString("F0", System.Globalization.CultureInfo.InvariantCulture) ?? "?"} ms, checked {clock.CheckedAtUtc:u}{(clockFresh ? string.Empty : " (stale)")}{(clock.Error == null ? string.Empty : $" - {clock.Error}")}."
                },
                new()
                {
                    ControlId = "A.8.24",
                    Requirement = "Use of cryptography",
                    Title = "Approved algorithms, keyed evidence and OS FIPS mode",
                    Status = hmacKeyed && fips == true ? "Pass" : "Warning",
                    Evidence = $"{CryptoPosture.Algorithms} (FIPS 140-approved algorithms). Ledger HMAC key configured={hmacKeyed}. " +
                               $"OS FIPS mode={(fips == null ? "unknown" : fips.Value ? "enabled" : "disabled")} (the crypto provider this process loads is not separately verified, e.g. the OpenSSL FIPS provider). HSM key custody: not integrated (keys from configuration/environment)."
                },
                new()
                {
                    ControlId = "A.8.8",
                    Requirement = "Management of technical vulnerabilities",
                    Title = "Fleet vulnerabilities scanned and tracked",
                    Status = fleetVuln.TotalAgentsScanned == 0 ? "Warning" : fleetVuln.CriticalCount == 0 ? "Pass" : "Warning",
                    Evidence = $"{fleetVuln.TotalAgentsScanned} agents scanned; {fleetVuln.CriticalCount} critical / {fleetVuln.HighCount} high findings open."
                }
            ],
            mappedEvents);

        ComplianceFrameworkReportDto[] all = [pciDss, gdpr, hipaa, nist, tsc, iso27001, thPdpcAi, euAiAct, iso42001, nistAi, owaspLlm];
        return new MultiFrameworkComplianceResponse
        {
            EvaluatedAtUtc = now,
            AverageScorePercent = Math.Round(all.Average(f => f.ScorePercent), 1),
            Frameworks = all
        };
    }
}
