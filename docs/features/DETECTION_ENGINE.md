# Threat Detection, Risk Scoring & Hunting Engine (`IMPLEMENTED` / `IN_PROGRESS` eBPF)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** `SigmaRuleEngine.cs`, `DynamicRiskEngine.cs`, `ThreatHuntingService.cs`, `PostureAndCveService.cs`, `EbpfFileTracingService.cs`

---

## 1. Multi-Stage Detection Pipeline (`IMPLEMENTED`)

1. **Inline Bidirectional Threat & Leak Shield (`Tum.Log`):**
   - `TumThreatDetector` inspects inbound request paths/queries/payloads.
   - `OutboundLeakDetector` scans outbound payloads for exposed secrets, DB exceptions, and stack traces without storing raw snippets.
2. **Sigma Evaluation (`SigmaRuleEngine` & `SigmaCorrelationEngine`):**
   - Compiles YAML rules from `rules/` and `{StorageDirectory}/custom_rules/` (`22` baseline rules including Sigma v2 `event_count` / `value_count` temporal correlation rules + user-defined custom rules).
3. **Dynamic Contextual Risk Scoring (`DynamicRiskEngine`):**
   - Produces a continuous `0–100` risk score combining Sigma match levels + high-impact MITRE bonus (`T1059`, `T1068`, `T1003`, `T1041`), inbound threat detections, outbound data leaks, PII redaction density (`PiiRedactedCount`), and configured `EnvironmentMultipliers` (e.g. `Production`); dispatches webhooks/Slack/Discord via `IAlertDispatcher` when breaching configured `AlertRiskThreshold`.

---

## 2. Threat Hunting & MITRE ATT&CK Coverage (`IMPLEMENTED`)

`ThreatHuntingService` (Wave B) correlates authentic WORM entries, compiled Sigma rules, and endpoint telemetry across **14 Enterprise MITRE ATT&CK Tactics** (`TA0043` Reconnaissance through `TA0040` Impact), producing hunting timelines and technique heatmaps via `ThreatHuntingController` (`radar:read` / `logs:read`).

---

## 3. Endpoint Posture, CVE & eBPF Posture

| Capability | Status | Details |
| :--- | :--- | :--- |
| **SCA Posture & OSV.dev CVE Scan** | `IMPLEMENTED` | `PostureAndCveService` evaluates runtime posture checks and queries `https://api.osv.dev/v1/querybatch` (max `100` packages/batch) fail-closed. |
| **Passive FIM (SHA-256)** | `IMPLEMENTED` | `Tum.Siem.Agent` computes authentic file SHA-256 hashes; `EndpointDepthService` detects hash/baseline drift. |
| **Compliance Frameworks Evaluator** | `IMPLEMENTED` | `ComplianceFrameworksService` evaluates 15 frameworks honestly from live config, WORM integrity, audit trail, FIM, NTP and incident state, including ISO/IEC 27001:2022 Annex A and NIST CSF 2.0 (one set of checks reported under both identifiers) and a Thai statutory pack (Computer Crime Act s.26, PDPA s.37(4), Cybersecurity Act CII) built on the same checks. Readiness evidence only, never a certification. |
| **Kernel eBPF Probes** | `IN_PROGRESS` | `EbpfPacketSniffer`, `EbpfFileHookMonitor`, and `EbpfFileTracingService` are user-space simulated prototypes; live kernel eBPF hooks are not active. |
