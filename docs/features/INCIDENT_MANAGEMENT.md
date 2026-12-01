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
| **Thai Notification Draft** | `GET /api/incidents/{incidentId}/notification-draft?form=pdpa\|csa` | `incidents:read` | Pre-filled draft for the PDPC Office (PDPA s.37(4); `NotifyByUtc` is an estimate, 72 h from case opening: if the organization knew of the breach earlier, the deadline runs from that earlier time) or the regulator/NCSA (Cybersecurity Act, proposed s.60 level from severity), plus the fields the organization must complete. Never submitted by the SIEM; not legal advice. |
| **Delete Incident** | `DELETE /api/incidents/{incidentId}` | `incidents:delete` | Administrator-only deletion. |

---

## 3. Automated Containment Boundaries (`PLANNED`)

Automated containment playbooks (SOAR orchestration, firewall/IAM quarantine webhooks, SLA escalation timers, and multi-tenant case isolation) are **`PLANNED`** and not yet implemented in executable backend code (see [`FEATURES.md`](../FEATURES.md)).
