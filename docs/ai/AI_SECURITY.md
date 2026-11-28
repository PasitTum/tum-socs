# AI Security Controls (`IMPLEMENTED` Runtime Guards)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [`AI_ARCHITECTURE.md`](AI_ARCHITECTURE.md)
- **Code References:** [`AiThreatAnalyzerService.cs`](../../Tum.Siem.Infrastructure/Detection/AiThreatAnalyzerService.cs), `tests/Tum.Log.Tests/AiThreatAnalyzerTests.cs`

---

## 1. Runtime LLM Security Boundaries (`IMPLEMENTED`)

| Risk | Control Implemented | Source Verification |
| :--- | :--- | :--- |
| **Sensitive PII & Secret Egress** | Every telemetry event sent to `AiThreatAnalyzerService` passes through `ITumPiiSanitizer.SanitizeText` again before prompt assembly, masking Thai Citizen IDs, Credit Cards, Phones, Emails, JWTs, and JSON secrets. | `AiThreatAnalyzerService.cs` (`SanitizedTelemetryEvent`) |
| **Prompt Injection via Log Payloads** | Untrusted event payloads are wrapped inside `<untrusted_telemetry_evidence>` delimiters and sanitized with `UntrustedDelimiterRegex` (`100ms` regex timeout) to strip forged closing/opening delimiter tags; custom analyst questions are capped at `500` characters (`MaxCustomQuestionLength`). | `AiThreatAnalyzerService.cs:52, 89-92` |
| **Server-Side Request Forgery (SSRF)** | Explicitly blocks AWS/GCP/Azure metadata hosts and IPs (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `metadata.goog`, `fd00:ec2::254`) and validates provider endpoint schemes before dispatching HTTP requests. | `AiThreatAnalyzerService.cs:73-87` |
| **Credential Exposure** | Provider API keys are persisted only in `ai_provider_config.json` (never serialized back to API responses; `ApiKeyMasked` returned instead) and restricted to `ai:configure` (`Administrator` default). | `AiThreatAnalysisModels.cs`, `SiemPermissions.cs` |
| **Disabled / Unconfigured AI Calls** | Fails closed explicitly rather than inventing synthetic threat analyses (`EI-VS v2.0.0 Rule 2`). | `AiThreatAnalyzerService.cs` |

---

## 2. Engineering Agent Security Rules

Autonomous AI coding agents must obey [`AGENTS.md`](../../AGENTS.md):
- Never commit API keys, `.env` secrets, signing keys, or raw customer telemetry.
- Never approve or merge their own PRs or weaken auth/RBAC/cryptography/CI gates to make builds pass.
