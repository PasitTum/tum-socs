# AI Model Lifecycle (`PARTIAL` Config Management / `PLANNED` Automated Evals)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`AiThreatAnalyzerService.cs`](../../Tum.Siem.Infrastructure/Detection/AiThreatAnalyzerService.cs), [`AiThreatAnalysisModels.cs`](../../Tum.Siem.Domain/Entities/Detection/AiThreatAnalysisModels.cs)

---

## 1. Provider Configuration & Validation (`IMPLEMENTED`)

Administrators (`ai:configure`) manage active model bindings through `AiController`:
- **Bounded Inference Parameters:** Enforces safe runtime bounds (`TimeoutSeconds`: `5–180s`, `Temperature`: `0.0–1.5`, `MaxTokens`: `128–8192`).
- **Live Connectivity Testing:** `AiConnectionTestResponse` probes the active or candidate model endpoint, reports `IsLocalEndpoint` (`localhost`/loopback/RFC 1918 vs remote endpoint; `ValidateBaseUrl` permits both `http` and `https` schemes and operators must configure `https://` explicitly for external providers), fails closed on unreachable/invalid configs, and logs sanitized connectivity telemetry.
- **Zero Plaintext Leakage:** Existing keys can be retained across parameter edits or explicitly cleared via `ClearApiKey`, and responses return only `HasApiKey` + `ApiKeyMasked`.

---

## 2. Engineering Agent Model Routing (`IMPLEMENTED` Policy / External Harness)

For autonomous coding & review workflows inside `TUMOhm/tum-socs`:
- **Primary PR Review:** **CodeRabbit** (automated PR diff, CWE security, Clean Architecture checks via [`.coderabbit.yaml`](../../.coderabbit.yaml)).
- **Code Authoring Agents:** Operate semi-autonomously on `feature/*`, `bugfix/*`, or `docs/*` branches off `develop` under [`AGENTS.md`](../../AGENTS.md) and [`AI_APPROVAL_POLICY.md`](AI_APPROVAL_POLICY.md).

---

## 3. Planned Lifecycle Governance (`PLANNED`)

Automated offline evaluation suites for SIEM triage accuracy, drift detection across upgraded local/cloud model weights, and canary prompt rollout gates are **`PLANNED`** and not yet automated in CI.
