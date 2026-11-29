# AI Guard SDK Telemetry (`PARTIAL`: server endpoint built, client SDK pending)

- **Code References:** `Tum.Siem.Server/Controllers/AiGuardController.cs`, `Tum.Siem.Application/Contracts/Ingestion/AiGuardEventDto.cs`
- **Tests:** `tests/Tum.Log.Tests/AiGuardTelemetryTests.cs`

An app-level AI guard SDK checks each prompt, response or tool call locally (PII, prompt-injection signals), applies its mode, then sends one async event here. The server never trusts the SDK's redaction: the preview is sanitized again by `TumPiiSanitizer` before it is sealed in the WORM ledger, and central Sigma rules (`rules/ai_security/`) evaluate it like any other telemetry.

## Endpoint

`POST /api/ai-guard/events` with a `logs:ingest` bearer token. Returns `202 Accepted` with `IngestLogResponse` (`logId`, `sigmaMatchesCount`, `piiRedacted`, ...) or `400` with a `ProblemDetails` naming the bad field.

## Event schema (JSON, camelCase)

| Field | Type | Rules |
| :--- | :--- | :--- |
| `app` | string | Required. 1-64 of `A-Z a-z 0-9 . _ : -`. Stored as `ApplicationName = ai-guard:{app}`. |
| `sdkVersion` | string? | Free text. |
| `direction` | string | `prompt`, `response` or `tool_call`. |
| `mode` | string | `monitor`, `redact` or `block`. |
| `decision` | string | `allowed`, `redacted` or `blocked`. Only `block` mode can send `blocked`. |
| `model`, `tool` | string? | At most 128 characters each. |
| `piiCategories` | string[] | At most 20. Each must be a `PiiType` name (e.g. `EmailAddress`, `ThaiNationalId`). |
| `injectionSignals` | string[] | At most 20 short labels (same charset as `app`), e.g. `ignore-previous-instructions`. |
| `contentSha256` | string? | 64 hex characters: hash of the original text, for correlation without content. |
| `preview` | string? | At most 2,000 characters, already redacted by the SDK; re-sanitized on the server. |
| `latencyMs` | number? | SDK check latency. |
| `timestampUtc` | string? | ISO 8601; defaults to server receive time. |

## Mapping to the ledger

- `EventName` = `AI.GUARD.PROMPT` / `AI.GUARD.RESPONSE` / `AI.GUARD.TOOL_CALL`; `StandardAction` = `AI_GUARD_{DECISION}`.
- Severity `High` and category `SecurityThreat` when there are injection signals or the decision is `blocked`; `Medium` when redacted or PII was found; otherwise `Information`.
- The payload is a `key=value` summary with the preview last. `=` inside values or the preview becomes `≡`, so preview text cannot forge summary fields.

## Not built yet

The client SDK (language to be decided by the project owner), local redaction rules shared with the server, and batching/retry on the client side.
