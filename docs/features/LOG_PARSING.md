# Log Parsing, Normalization & PII Sanitization (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`LogDecoderPipeline.cs`](../../Tum.Log/Infrastructure/Decoders/LogDecoderPipeline.cs), [`TumPiiSanitizer.cs`](../../Tum.Log/Infrastructure/TumPiiSanitizer.cs), `OutboundLeakDetector.cs`

---

## 1. Raw Log Decoder Pipeline (`LogDecoderPipeline`)

Raw logs arriving via HTTP batch endpoints (`DecodersController`) or Syslog (`SyslogListenerService`) pass through `LogDecoderPipeline.CreateDefault()` with a strict **`32 KB` (`32 * 1024`) maximum line cap** (`MaxRawLogLength`) and `100ms` regex execution timeouts to prevent ReDoS:

| Decoder | Format Coverage | Cascading Behavior | Status |
| :--- | :--- | :--- | :--- |
| `WindowsEventXmlDecoder` | Windows Event Log XML | Normalizes EventID, channel, provider, host | `IMPLEMENTED` |
| `OcsfAiTelemetryDecoder` | OCSF JSON from LLM gateways / AI agents (direct or in syslog) | Normalizes to `AI.TOOL_CALL` / `AI.EGRESS` / `AI.PROMPT` with a `key=value` summary (tool, `authorized`, `bytes_out`, `egress_volume`) that the ATT&CK v20 AI rules (T1698, T1700) match | `IMPLEMENTED` |
| `NginxAccessLogDecoder` | Nginx / Apache combined access logs | Extracts IP, method, path, HTTP status, user-agent | `IMPLEMENTED` |
| `OpenSshAuthLogDecoder` | `sshd` & `sudo` auth syslog messages | Normalizes failed/accepted auth & source IP | `IMPLEMENTED` |
| `FirewallLogDecoder` | UFW, iptables, pf kernel drop/allow logs | Extracts src/dst IP, ports, protocol, action | `IMPLEMENTED` |
| `SyslogRfcDecoder` | RFC 5424 & RFC 3164 headers | Parses facility/severity/host and cascades inner message to specialized decoders above | `IMPLEMENTED` |

---

## 2. PII Redaction & Outbound Leak Shield (`TumPiiSanitizer`)

When `TumLogOptions.EnableAutoPiiMasking` is `true` (default), `TumLogEngine.LogAsync` invokes `TumPiiSanitizer` across `PayloadSanitized`, `RequestPath` (path + query parameters), and `UserId` before sealing into `TamperProofLogChain` or forwarding to external AI providers *(if `EnableAutoPiiMasking` is disabled, `TumLogEngine.LogAsync` skips inbound sanitization and writes payloads unmasked)*:

| Data Category | Option Toggle | Validation / Pattern |
| :--- | :--- | :--- |
| **Thai National ID** | `MaskThaiNationalId` | 13-digit pattern validated against **Modulo-11 check digit** |
| **Credit Card PAN** | `MaskCreditCard` | 15–16 digit patterns validated against **Luhn checksum** |
| **Passport Number** | `MaskPassportNumber` | `\b[A-Z]{1,2}\d{7,8}\b` |
| **Thai Phone Number** | `MaskPhoneNumber` | Domestic `06/08/09...` and `+66...` formats |
| **Email Address** | `MaskEmailAddress` | RFC-like local/domain pattern |
| **JWT Bearer Tokens** | `MaskBearerToken` | `Bearer eyJ...` header patterns |
| **Secrets & Passwords in JSON** | `MaskSecretsAndPasswords` | JSON keys (`password`, `secret`, `apiKey`, `token`, `private_key`, `pin`) |

**Raw PII Protection Guarantee:** Newly written entries never persist `RawSnippet` values in `RedactedDetails` or `OutboundLeaks` (enforced by tests). Legacy ledgers written prior to that fix may still contain `RawSnippet` entries; operators can migrate them with the offline [Data Retention Scrubber](DATA_RETENTION.md#3-offline-raw-pii-scrubbing-ledger-scrub-raw-pii) (`ledger scrub-raw-pii`), and must restrict/purge the `--backup` directory afterwards because backup copies preserve pre-scrub files.
