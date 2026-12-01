# RBAC, Permission Scopes & Tenant Isolation

- **Status:** `IMPLEMENTED` (37 granular permissions, Permission Groups, server/UI gates) · **`PLANNED`** (Multi-Tenant Isolation / `TenantId`)
- **Source Reference:** [`Tum.Siem.Domain/Authorization/SiemPermissions.cs`](../../Tum.Siem.Domain/Authorization/SiemPermissions.cs) · `AuthService.cs` · `RbacPermissionsTests.cs`

---

## 1. Canonical Roles & Default Permission Inheritance

`AuthService` binds three built-in role templates (`Administrator`, `SOCAnalyst`, `ComplianceAuditor`), combines them with Permission Group grants (`groups:manage`), and allows explicit per-user overrides (`users_registry.json` or PostgreSQL `permissions_json`):

| Role | Default Scope & Responsibilities | Default Restrictions (Before Overrides / Groups) |
| :--- | :--- | :--- |
| **`Administrator`** | Full grant of all **37** `SiemPermissions` across system configuration, user/group management, OIDC, AI setup, integrations, Sigma rules, and operations. | Protected against self-deletion and deletion/demotion of the last active Administrator (fail-closed `400`). |
| **`SOCAnalyst`** | Operational monitoring, log ingestion/query, incident triage (`incidents:read/write`), Sigma read/sandbox (`rules:read`), posture scans, agents read, AI analysis (`ai:analyze`), OT baselines and alerts (`ot:read`). | Default template omits user/group administration, alert channels, system settings, OIDC, AI config, and destructive deletions unless granted via groups/overrides. |
| **`ComplianceAuditor`** | Read-only radar/logs/incidents/rules/posture + Compliance read (`compliance:read`) + Web Activity Audit read & export (`audit:read`, `audit:export`). | Default template omits log ingestion, settings/rule mutations, infra/connectors, and account management unless an administrator adds explicit overrides or group memberships. |

---

## 2. Complete 37-Permission Catalog (`SiemPermissions`)

| Module | Permission Code | Default Roles |
| :--- | :--- | :--- |
| **Radar & Graph** | `radar:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| **Log Explorer & Ingest** | `logs:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `logs:ingest` | `Administrator`, `SOCAnalyst` |
| **Incidents** | `incidents:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `incidents:write` | `Administrator`, `SOCAnalyst` |
| | `incidents:delete` | `Administrator` |
| **Detection Rules** | `rules:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `rules:write`, `rules:delete` | `Administrator` |
| **Log Decoders** | `decoders:read` | `Administrator`, `SOCAnalyst` |
| **Posture & CVE** | `posture:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `posture:scan` | `Administrator`, `SOCAnalyst` |
| **Endpoint Agents** | `agents:read` | `Administrator`, `SOCAnalyst` |
| | `agents:manage`, `agents:delete` | `Administrator` |
| **AI Analyzer** | `ai:analyze` | `Administrator`, `SOCAnalyst` |
| | `ai:configure` | `Administrator` |
| **OT Hygiene & Drift** | `ot:read` | `Administrator`, `SOCAnalyst` |
| | `ot:manage` | `Administrator` |
| **Compliance & Audit** | `compliance:read` | `Administrator`, `SOCAnalyst`, `ComplianceAuditor` |
| | `compliance:write` | `Administrator` |
| | `audit:read`, `audit:export` | `Administrator`, `ComplianceAuditor` |
| **Cloud & Docker** | `integrations:read`, `integrations:operate` | `Administrator` |
| **Deployment & Infra** | `deployment:read`, `infra:operate` | `Administrator` |
| **Administration** | `users:read`, `users:manage`, `users:delete`, `groups:manage` | `Administrator` |
| | `alerts:read`, `alerts:manage`, `alerts:delete` | `Administrator` |
| | `settings:read`, `settings:manage`, `oidc:manage` | `Administrator` |

---

## 3. Permission Scope & Tenant Isolation

### Current Scope & Enforcement Model (`IMPLEMENTED`)
Every permission above operates at **Single-Tenant Instance Scope**:
- **Local HMAC Bearer Tokens:** Tokens do not embed static permission claims; `BearerTokenAuthenticationHandler` resolves effective permissions live from `AuthService` and materializes `permission` claims onto the `ClaimsPrincipal` checked by server-side `SiemPermissions` policies. *(Resolution semantics: if explicit per-user permissions are configured on an account, that list **replaces** the built-in role template rather than adding to it; Permission Group memberships are then **unioned/added** on top.)*
- **RS256 OIDC Access Tokens:** Claims in validated OIDC JWTs are evaluated against the same ASP.NET Core authorization policies and mirrored in `Tum.Siem.Web` route guards.
- **Agent Ingest Endpoints:** Anonymous ingestion routes (`AgentIngestController`, `AgentsController.Heartbeat`, `EndpointDepthController`) bypass user permission policies and authenticate instead via constant-time `X-Agent-Token` hash verification.

### Multi-Tenant Isolation Model (`PLANNED`)
A repository-wide search across `Tum.Siem.Domain`, `Tum.Siem.Application`, `Tum.Siem.Infrastructure`, `Tum.Siem.Server`, and `Tum.Log` confirms **no `TenantId` isolation layer is currently implemented in C# code** (`PLANNED`). Before supporting multi-tenant hosting:
1. **Identity Claim Binding:** Add an immutable server-verified `tenant_id` claim issued during login/OIDC exchange (never trusted from client query/body parameters).
2. **Row-Level / Partition Scoping:** Scope PostgreSQL control-plane tables (`tenant_id` composite keys / Row-Level Security), WORM ledger directories (`{StorageDirectory}/{tenant_id}/`), and ClickHouse `WHERE tenant_id = {t_id:String}` mandatory query filters.
3. **Agent Enrollment Isolation:** Bind each endpoint agent token (`agents_registry`) to a single `tenant_id` so compromised agent credentials cannot ingest into or query another tenant.
4. **Adversarial Cross-Tenant Tests:** Require negative integration tests proving `403`/`404` fail-closed isolation before marking multi-tenancy `IMPLEMENTED`.
