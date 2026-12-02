# Incident Management (`IMPLEMENTED` Base / `PLANNED` SOAR)

- **Governance Baseline:** [RFC-DOCS-001](../RFC-DOCS-001.md) · **Code References:** [`IncidentsController.cs`](../../Tum.Siem.Server/Controllers/IncidentsController.cs), [`IncidentManagementService.cs`](../../Tum.Siem.Infrastructure/Operations/IncidentManagementService.cs)

---

## 1. Incident Case Lifecycle (`IMPLEMENTED`)

Operators create and triage security incident cases persisted atomically in `{StorageDirectory}/incidents.json` or PostgreSQL (`IControlPlaneStore`):

```mermaid
stateDiagram-v2
    [*] --> open
    open --> investigating: Status updated to investigating
    investigating --> contained: Status updated to contained
    investigating --> false_positive: Dismissed as benign
    contained --> resolved: Remediation verified
    open --> resolved: Direct resolution
    open --> false_positive: False positive confirmed
```

> **Note:** Updating `AssignedTo`, `Severity`, or triage `Notes` without supplying a new `Status` preserves the current incident status (an `open` incident stays `open` when assigned); any valid transition among `open`, `investigating`, `contained`, `resolved`, and `false_positive` is accepted.

Supported status filters validated fail-closed via `IncidentTaxonomy.TryNormalizeStatus`:
- `open`, `investigating`, `contained`, `resolved`, `false_positive`

---

## 2. Capabilities & Permissions

| Operation | Route (`api/incidents`) | Required Policy | Details |
| :--- | :--- | :--- | :--- |
| **List / Filter Incidents** | `GET /api/incidents?status=...` | `incidents:read` | Filters by status; invalid statuses return `400 Bad Request`. |
| **Create Incident** | `POST /api/incidents` | `incidents:write` | Links severity, description, source IP, `RelatedLogIds`, and `MitreTechniques`. |
| **Update / Assign / Append Note** | `PATCH /api/incidents/{incidentId}` | `incidents:write` | Updates status, assignee, severity, or appends triage notes (`IncidentNoteDto`) with `TimeProvider` timestamps. |
| **Delete Incident** | `DELETE /api/incidents/{incidentId}` | `incidents:delete` | Administrator-only deletion. |

---

## 3. Automated Containment Boundaries (`PLANNED`)

Automated containment playbooks (SOAR orchestration, firewall/IAM quarantine webhooks, SLA escalation timers, and multi-tenant case isolation) are **`PLANNED`** and not yet implemented in executable backend code (see [`FEATURES.md`](../FEATURES.md)).

---

## AI Containment Copilot & Approval Gate — approval gate & WORM audit `IMPLEMENTED`; SOAR execution backends `PLANNED` (TS-8)

`POST /api/ai/analyze` may return `containmentProposals`: structured actions the model recommends (`block-indicator`, `revoke-session`, `isolate-host`). Anything else the model says is dropped, at most 10 survive, and **none is executed from model output**.

| Step | Who | What is recorded |
| :--- | :--- | :--- |
| Proposal | the AI analysis | `pending` proposal with id, recommendation digest (SHA-256 over action, target, reason and the analysis prompt hash) and a blast-radius preview measured on recent telemetry |
| Approve | `incidents:write` operator + justification (10-1000 chars) | runs the configured `IContainmentExecutor` (SOAR playbook) → `executed` / `execution-failed`; without an executor → `approved-awaiting-executor` (recorded, not executed) |
| Reject | `incidents:write` operator + justification | `rejected`, no action |

Every decision appends a `CONTAINMENT.APPROVED` / `CONTAINMENT.REJECTED` entry to the WORM ledger (operator, proposal, digest, analysis prompt hash, justification) **before** anything is dispatched; if the ledger refuses it, the proposal is released back to pending and nothing runs. The outcome follows as `CONTAINMENT.OUTCOME`; an outcome the ledger refuses is kept and written on the next decision, without re-executing. An interrupted execution is recorded as `execution-interrupted` for reconciliation with the backend, never retried automatically. A proposal can be decided once (a second decision gets 409). Endpoints: `GET /api/containment/proposals?status=`, `POST /api/containment/proposals/{id}/approve|reject` with `{ "justification": "..." }`. The AI Analyzer view renders the proposals as Approve & Execute / Reject cards for operators with `incidents:write`.

Proposals are kept in memory (2,000, decided ones evicted first); the WORM entries are the durable record. Execution backends arrive with the SOAR playbooks (TS-8).
