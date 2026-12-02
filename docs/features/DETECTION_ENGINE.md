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
| **Compliance Frameworks Evaluator** | `IMPLEMENTED` | `ComplianceFrameworksService` evaluates 5 frameworks honestly from live config, WORM integrity, audit trail, and FIM state. |
| **Kernel eBPF Probes** | `IN_PROGRESS` | `EbpfPacketSniffer`, `EbpfFileHookMonitor`, and `EbpfFileTracingService` are user-space simulated prototypes; live kernel eBPF hooks are not active. |

---

## Adversarial Evasion Harness (CI gate)

`AdversarialEvasionHarnessTests` runs deterministic evasion mutations against four boundaries on every test run:

| Target | Seeds | Mutations | Gate |
| :--- | :--- | :--- | :--- |
| Sigma detection | every golden-corpus attack | case, whitespace/tab, `%20`, `+`, SQL `/**/`, zero-width, Cyrillic homoglyphs, fullwidth, HTML entities, base64 | no new bypass vs. `Fixtures/adversarial-baseline.json` |
| `TumPiiSanitizer` | Thai ID, card, email, phone | dash/space/dot groups, fullwidth digits, zero-width, adjacent letters | zero escapes |
| `LogText` (log forging) | CR/LF, NEL, U+2028/2029, VT, FF, ANSI, NUL | — | zero escapes |
| SSRF guard | metadata / link-local hosts | decimal, hex, octal, IPv4-mapped, trailing dot, case | zero escapes |

The baseline lists tolerated bypasses (currently only base64-wrapped payloads, left to the Sigma `base64` modifiers). A new bypass fails the build; a listed one that stops bypassing also fails, so the list only shrinks. Re-record deliberately with `TUM_ADVERSARIAL_RECORD=1`. Rates are printed per target.

Hardening this harness drove: each Sigma rule matches as written OR on evasion-normalized text, decided per whole rule (so a normalized `not` filter can never suppress a raw match), with `contains` comparing canonical text (`SigmaEvasionNormalizer`: HTML/URL decode, NFKC, format characters removed, SQL comments and whitespace runs collapsed, common Cyrillic/Greek confusables folded). The raw match still applies, so normalization can only add detections. `TumPiiSanitizer` strips format characters and maps fullwidth ASCII before matching, accepts any `[ .-]` grouping and adjacent letters for Thai IDs and cards (checksum/Luhn validation still decides) and for phones after the `0`/`+66` prefix digit (e.g. `08-1234-5678`, `081-234-5678`, `+66 81 234 5678`). Raw secrets are masked before canonicalization, so canonicalizing punctuation can't shift a secret's boundary.
