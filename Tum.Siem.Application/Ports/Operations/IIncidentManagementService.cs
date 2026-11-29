// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Domain.Entities.Operations;
namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Service contract for managing security incident cases, triage transitions, and analyst timeline notes.
/// </summary>
public interface IIncidentManagementService
{
    /// <summary>
    /// Lists security incidents with optional status filter and aggregate status counters.
    /// </summary>
    IncidentListResponse ListIncidents(string? statusFilter = null);

    /// <summary>
    /// Creates and persists a new security incident case.
    /// </summary>
    SecurityIncidentDto CreateIncident(CreateIncidentRequest request, string createdBy);

    /// <summary>
    /// Updates an existing incident's status, assignee, severity, or appends a timeline note.
    /// Returns <c>null</c> if the incident does not exist.
    /// </summary>
    SecurityIncidentDto? UpdateIncident(string incidentId, UpdateIncidentRequest request, string actor);

    /// <summary>
    /// Deletes a security incident case by ID.
    /// </summary>
    bool DeleteIncident(string incidentId);
}
