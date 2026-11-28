# Log Ingestion & Flash Crowd Governance (`IMPLEMENTED`)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** `EventIngestionPipeline.cs`, `SyslogListenerService.cs`, `SmartSamplingGovernor.cs`, `LogsController.cs`, `AgentIngestController.cs`

---

## 1. Ingestion Paths

| Channel | Endpoint / Listener | Auth / Transport Controls | Status |
| :--- | :--- | :--- | :--- |
| **HTTP Event Ingest** | `POST /api/logs/ingest` (`LogsController`) | Requires `[Authorize(Policy = "logs:ingest")]` (JWT Bearer). | `IMPLEMENTED` |
| **Decoded Batch Ingest** | `DecodersController` / `DatasetController` | Requires `logs:ingest` / `decoders:read` permissions. | `IMPLEMENTED` |
| **Endpoint Agent Ingest** | `AgentIngestController` | Constant-time SHA-256 `X-Agent-Token` authentication (`agents_registry`). | `IMPLEMENTED` |
| **Syslog UDP / TCP** | `SyslogListenerService` (`Siem:Syslog:UdpPort` / `TcpPort`, container port `5514`) | Unauthenticated plaintext (`RFC 5426` / `RFC 6587`); deploy only on trusted internal networks. | `IMPLEMENTED` |
| **Cloud & Docker Pullers** | `CloudConnectorsService` (`IntegrationsController`) | SSRF-guarded external Docker/GitHub/Graph/CloudTrail/GCP pullers (`integrations:operate`); fails closed when disabled. | `IMPLEMENTED` |

---

## 2. Pipeline Behavior & Smart Sampling (`SmartSamplingGovernor`)

1. **WORM Durability Before Sampling:** `EventIngestionPipeline.IngestAsync` writes 100% of events through `ITumLogEngine.LogAsync` (PII redaction + WORM SHA-256 chain persistence) **before** evaluating sampling.
2. **Flash Crowd Protection:** When live EPS exceeds `_surgeThresholdEps` (`10,000` default) or force-surge mode is active, `SmartSamplingGovernor` samples benign repetitive polling (e.g., static assets `.js`/`.css`/images, HTTP `GET /health`) at `1:20` from downstream in-memory analytics/alerting **only**.
3. **Guaranteed Forensic Escalation:** Events containing security keywords (`login`, `auth`, `admin`, `token`, `mimikatz`, `kerberos`, `4688`, `4672`, etc.), threats, or error status codes are never sampled out (`100%` retained).

---

## 3. Syslog Receiver Backpressure & Shutdown Semantics

- Bounded `Channel<SyslogMessage>` (`QueueCapacity = 10,000` default, single reader, `BoundedChannelFullMode.Wait`).
- **UDP:** Drops datagrams if oversized (`> 32 KB`) or queue is full (`DroppedMessages` counter incremented).
- **TCP:** Caps concurrent senders (`MaxTcpConnections = 256`), enforces idle timeout (`TcpIdleTimeoutSeconds = 300`), closes malformed/oversized streams immediately, and backpressures slow consumers through channel writes.
- **Shutdown:** Drains already-queued frames under a bounded `5s` timeout (`ShutdownDrainTimeout`) so stalled storage cannot hang process termination indefinitely.
