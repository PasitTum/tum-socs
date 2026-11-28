# TUM-OpenSIEM v2.1 SDLC Specification (SRS & SDD)

**Document ID:** `TUM-SDLC-SIEM-2026-V2.1`  
**Standard:** EI-VS v2.0.0 (`TUM-STD-ENG-001`)  
**Status:** Approved for Parallel Implementation  

---

## 1. Requirements Specification (SRS)

### FR-1: System Administration & RBAC (`/settings`)
- **FR-1.1 User Management:** Administrators can list, create, update (fullName, role, department, isActive, password reset), and delete user accounts.
- **FR-1.2 Security Invariants:** Passwords hashed with PBKDF2-SHA256 (120,000 iterations, 16-byte CSPRNG salt). Password hashes/salts are never serialized in API responses. Deletion of the currently authenticated user or the last active `Administrator` must fail closed (`400 BadRequest`). Disabled users fail authentication immediately.
- **FR-1.3 Durable Persistence:** Accounts persist atomically to `{StorageDirectory}/users_registry.json` and survive server restarts.
- **FR-1.4 Alert Channels:** Administrators can list, add, update, delete, and live-test notification channels (`discord`, `slack`, `webhook`) persisted to `{StorageDirectory}/alert_channels.json` with SSRF metadata IP blocking and masked endpoint URLs in list views.
- **FR-1.5 System Settings:** Administrators can view and update runtime settings (`alertRiskThreshold`, `enableThreatDetection`, `enableMerkleChaining`, `wormRetentionDays` >= 90, `ntpServerHost`, `defenseMode`) persisted to `{StorageDirectory}/system_settings.json`.

### FR-2: Detection Rules Lifecycle & Log Sandbox (`/rules`)
- **FR-2.1 Enable/Disable & Source Tracking:** Every rule exposes `enabled` (bool) and `source` (`"standard"` | `"custom"`). Disabling a rule excludes it from evaluation without deleting it.
- **FR-2.2 Durable Custom Rules:** Rules created/updated/uploaded via API persist to `{StorageDirectory}/custom_rules/{id}.yml`; toggle states persist to `{StorageDirectory}/rule_states.json` and reload on startup.
- **FR-2.3 Rule / Log Sandbox Tester (`POST /api/sigma/rules/test`):** Any authenticated operator can submit raw log text or structured fields to evaluate against active compiled rules, compute risk score, and inspect PII redaction without persisting to WORM storage.

### FR-3: Endpoint Agent Fleet (`/agents`)
- **FR-3.1 Enrollment:** Administrators enroll endpoint agents (`hostname`, `agentGroup`, `osPlatform`), receiving a one-time CSPRNG token (stored only as SHA-256 hash in `{StorageDirectory}/agents_registry.json`).
- **FR-3.2 Authenticated Heartbeat:** Agents post system inventory (`ipAddress`, `osVersion`, `cpuUsagePercent`, `memoryUsagePercent`, `diskUsagePercent`, `installedPackagesCount`) to `POST /api/agents/{agentId}/heartbeat` authenticated via constant-time `X-Agent-Token` hash comparison.
- **FR-3.3 Fleet Status:** Agents with heartbeat within 5 minutes report `active`; older heartbeats report `disconnected`; newly enrolled agents report `pending`.

### FR-4: Security Incident Triage (`/incidents`)
- **FR-4.1 Case Lifecycle:** Authenticated operators can create incident cases from alerts/logs or manually, filter by status (`open`, `investigating`, `contained`, `resolved`, `false_positive`), assign analysts, and append triage notes.
- **FR-4.2 Persistence:** Incidents persist atomically to `{StorageDirectory}/incidents.json`.

---

## 2. Locked REST API Contract (camelCase JSON)

| Endpoint | Method | AuthZ | Purpose |
| :--- | :---: | :--- | :--- |
| `/api/users` | `GET` | `Admin` | List all users (no password/salt) |
| `/api/users` | `POST` | `Admin` | Create new user |
| `/api/users/{username}` | `PUT` | `Admin` | Update profile/role/active/password |
| `/api/users/{username}` | `DELETE` | `Admin` | Delete user (guards self & last admin) |
| `/api/alerts/channels` | `GET` | `Authorize` | List configured alert channels (masked URL) |
| `/api/alerts/channels` | `POST` | `Admin` | Add alert channel |
| `/api/alerts/channels/{id}` | `PUT` | `Admin` | Update alert channel |
| `/api/alerts/channels/{id}` | `DELETE` | `Admin` | Delete alert channel |
| `/api/alerts/channels/{id}/test` | `POST` | `Admin` | Send live test webhook notification |
| `/api/settings/system` | `GET` | `Authorize` | Read runtime system configuration |
| `/api/settings/system` | `PUT` | `Admin` | Update & persist runtime settings |
| `/api/sigma/rules/{ruleId}/toggle` | `PATCH` | `Admin` | Enable or disable rule (`{ "enabled": bool }`) |
| `/api/sigma/rules/test` | `POST` | `Authorize` | Dry-run log evaluation against active rules |
| `/api/agents` | `GET` | `Authorize` | List enrolled agents & fleet summary |
| `/api/agents/enroll` | `POST` | `Admin` | Enroll new agent & issue one-time token |
| `/api/agents/{agentId}/heartbeat` | `POST` | `X-Agent-Token` | Receive agent heartbeat & telemetry |
| `/api/agents/{agentId}` | `DELETE` | `Admin` | Revoke and remove agent |
| `/api/incidents` | `GET` | `Authorize` | List incidents (optional `?status=...`) |
| `/api/incidents` | `POST` | `Authorize` | Create new incident case |
| `/api/incidents/{incidentId}` | `PATCH` | `Authorize` | Update incident status/assignee/notes |
| `/api/incidents/{incidentId}` | `DELETE` | `Admin` | Delete incident case |

---

## 3. Verification & Quality Gates (SDLC Phase 3 & 4)
1. **Static Analysis & Type Safety:** `oxlint` (0 warnings, 0 errors), `tsc -b --noEmit` (0 errors), `impeccable detect` (`[]`).
2. **Compilation:** `dotnet build Tum.Socs.sln` (0 warnings, 0 errors).
3. **Automated Test Suite:** `dotnet test Tum.Socs.sln --configuration Release` (100% pass, covering positive, RBAC 401/403, SSRF, fail-closed edge cases, and persistence across restart).
4. **Acceptance Testing:** Live API smoke tests + Playwright E2E responsive verification across Desktop (`1440x900`) and Mobile (`390x844`).
