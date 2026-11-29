# AI Security Controls (`IMPLEMENTED` Runtime Guards)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · [`AI_ARCHITECTURE.md`](AI_ARCHITECTURE.md)
- **Code References:** [`AiThreatAnalyzerService.cs`](../../Tum.Siem.Infrastructure/Detection/AiThreatAnalyzerService.cs), `tests/Tum.Log.Tests/AiThreatAnalyzerTests.cs`

---

## 1. Runtime LLM Security Boundaries (`IMPLEMENTED`)

| Risk | Control Implemented | Source Verification |
| :--- | :--- | :--- |
| **Sensitive PII & Secret Egress** | Telemetry events sent to `AiThreatAnalyzerService` pass through `ITumPiiSanitizer.SanitizeText` before prompt assembly. Redaction applies only when `EnableAutoPiiMasking` is `true` and each category's `Mask*` flag is enabled; otherwise `SanitizeText` returns input unchanged. **Operational Policy:** Production deployments using external/cloud AI providers MUST keep `EnableAutoPiiMasking=true` and all core `Mask*` flags enabled. | `AiThreatAnalyzerService.cs` (`SanitizedTelemetryEvent`), `TumPiiSanitizer.cs` |
| **Prompt Injection via Log Payloads** | Untrusted event payloads are wrapped inside `<untrusted_telemetry_evidence>` delimiters and sanitized with `UntrustedDelimiterRegex` (`100ms` regex timeout) to strip forged closing/opening delimiter tags; custom analyst questions are capped at `500` characters (`MaxCustomQuestionLength`). | `AiThreatAnalyzerService.cs:52, 89-92` |
| **Server-Side Request Forgery (SSRF) & Transport** | Explicitly blocks AWS/GCP/Azure metadata hosts and IPs (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`, `metadata.goog`, `fd00:ec2::254`) and limits URL schemes to `http`/`https` (`ValidateBaseUrl` does not block remote `http://`, so `https://` must be configured for external providers). | `AiThreatAnalyzerService.cs:73-87, 1246-1274` |
| **Model Output & AI Rules** | The analyst's free-text question goes in its own `<untrusted_analyst_question>` block, and forged delimiters are redacted. `severityAssessment` and `confidence` are normalized to the prompted enums; unknown labels become `Unknown` / `Low`. AI-suggested Sigma rules are registered through `POST /api/sigma/rules?origin=ai-suggested`, which is the path the AI view uses. That path rejects correlations and wildcard-only selections. It runs a sandbox dry-run in an isolated engine, which must not fire on benign baseline events, and tags the rule `tum.provenance.ai-suggested`. | `AiThreatAnalyzerService.cs`, `SigmaRuleLoaderService.cs`, `SigmaController.cs` |
| **Private-Network SSRF** | AI endpoints on private networks (RFC 1918, CGNAT 100.64/10, IPv6 ULA) are refused unless listed in `Ai:AllowedPrivateHosts` / `TUM_AI_ALLOWED_PRIVATE_HOSTS` (names or IPs), or unless `Ai:AllowPrivateNetworkEndpoints=true`. The policy is checked when the config is saved or tested, and again on every connection against the resolved address, so an innocent-looking name that resolves to an internal IP is refused. Loopback and public endpoints are unaffected. The sandbox allowlists its bundled `tum-local-ai`. Upstream error bodies go to the server log only; callers receive the status code. | `AiNetworkPolicy.cs`, `OutboundHttpSecurity.cs`, `AiThreatAnalyzerService.cs` |
| **Credential Exposure** | Provider API keys are stored in PostgreSQL (`IControlPlaneStore` when `ConnectionStrings:AppDatabase` is configured) or in `{StorageDirectory}/ai_provider_config.json` when unconfigured — never returned unmasked in API responses (`ApiKeyMasked` returned instead) and restricted to `ai:configure` (`Administrator` default). Protect/purge credentials in whichever store is active. | `AiThreatAnalyzerService.cs`, `AiThreatAnalysisModels.cs`, `SiemPermissions.cs` |
| **Credential Exposure** | Provider API keys are stored in PostgreSQL (`IControlPlaneStore` when `ConnectionStrings:AppDatabase` is configured) or in `{StorageDirectory}/ai_provider_config.json` when unconfigured — never returned unmasked in API responses (`ApiKeyMasked` returned instead) and restricted to `ai:configure` (`Administrator` default). Protect/purge credentials in whichever store is active. **Encrypted at rest:** the stored key is AES-256-GCM ciphertext (`v1:` prefix, purpose-bound) in both stores. The encryption key comes from `TUM_AI_KEY_ENCRYPTION_KEY` (base64, 32 bytes; set it from a secret manager), or is generated once into `{StorageDirectory}/ai_key_encryption.key` (owner-only), so a Postgres dump alone never yields the API key. Legacy plaintext keys are re-encrypted on first load. A key that does not decrypt (rotated or lost encryption key, altered value) fails closed: keyed providers do not run, and the stored value is kept until an administrator saves a new key or clears it. Back up the encryption key with the data; losing it means re-entering the API key. | `AiThreatAnalyzerService.cs`, `AiThreatAnalysisModels.cs`, `SiemPermissions.cs` |
| **Disabled / Unconfigured AI Calls** | Fails closed explicitly rather than inventing synthetic threat analyses (`EI-VS v2.0.0 Rule 2`). | `AiThreatAnalyzerService.cs` |

---

## 2. Engineering Agent Security Rules

Autonomous AI coding agents must obey [`AGENTS.md`](../../AGENTS.md):
- Never commit API keys, `.env` secrets, signing keys, or raw customer telemetry.
- Never approve or merge their own PRs or weaken auth/RBAC/cryptography/CI gates to make builds pass.
