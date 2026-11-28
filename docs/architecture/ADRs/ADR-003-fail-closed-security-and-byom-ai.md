# ADR-003: Fail-Closed Security Boundaries & Hybrid BYOM AI Governance (`IMPLEMENTED` / `PARTIAL`)

- **Status:** `IMPLEMENTED` security boundaries & SSRF/PII guards; `PARTIAL` AI automated workflow/lifecycle automation
- **Governance:** [RFC-DOCS-001](../../RFC-DOCS-001.md) · [EI-VS v2.0.0 Rule 2](../../../GEMINI.md)

## Context

Enterprise SIEM deployments operate across both air-gapped on-premises networks and cloud-connected environments, while handling sensitive credentials, PII, and untrusted log payloads. Security boundaries (auth, crypto, CWE-319 credential transport) must never silently degrade into mock success states, nor transmit configured credentials/PII insecurely to external endpoints or LLM providers.

## Decision

1. **Strict Fail-Closed Boundaries:**
   - Auth/RBAC (`AuthService`, `SiemPermissions`, `OidcProviderService`), WORM integrity verification (`TamperProofLogChain`), agent authentication (`X-Agent-Token`), ClickHouse **credentialed** transport (`ClickHouseStorageOptions` & `ClickHouseSinkAdapter` CWE-319 TLS checks), and Production TLS (`TUM_REQUIRE_TLS`) reject invalid or unauthenticated configurations rather than falling back silently. *(Note: credential-free `http://` ClickHouse endpoints are permitted by validation, so unauthenticated deployments still rely on network isolation or operator TLS.)*
2. **Hybrid Local + Cloud BYOM AI (`AiThreatAnalyzerService`):**
   - Support local inference (`Ollama`) alongside cloud APIs (`OpenAiCompatible`, `Gemini`, `Anthropic`).
   - Re-sanitize telemetry via `ITumPiiSanitizer`, block cloud metadata IPs (`169.254.169.254`, etc.) via SSRF validation, isolate untrusted evidence inside `<untrusted_telemetry_evidence>` delimiters, and mask API keys in all API responses.
3. **Human Approval Gate for AI Agents:**
   - Autonomous development agents operate strictly under `AGENTS.md`, `GEMINI.md` DoA tiers, and mandatory human PR approval (`main` protection).

## Consequences

- **Positive:** Prevents accidental cleartext credential exposure (CWE-319), metadata SSRF (CWE-918), PII leakage to external LLMs, and deceptive "healthy" statuses when dependencies fail.
- **Trade-off & Classification Boundary:** Operators deploying credentialed ClickHouse over non-loopback `http://` inside trusted private Docker/Kubernetes networks must explicitly opt in via `AllowInsecureTransport=true`. `IsPrivateOrInClusterHost` classifies hosts syntactically (RFC1918/link-local/ULA IPs or single-label / `.local` / `.internal` / `.svc.cluster.local` names) without DNS resolution, so operators must reserve internal suffixes for truly isolated networks and prefer `https://`.
