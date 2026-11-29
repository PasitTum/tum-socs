// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Application.Ports.Ingestion;

/// <summary>
/// Interface for application-level smart sampling and surge protection during mass user rushes (e.g. OCSC / ก.พ. 100k-300k exam rush).
/// </summary>
public interface ISmartSamplingGovernor
{
    /// <summary>
    /// Evaluates an incoming log entry to determine if it must be retained or sampled.
    /// </summary>
    SamplingDecision Evaluate(TumLogEntry entry);

    /// <summary>
    /// Retrieves current operational metrics and surge status.
    /// </summary>
    GovernorStats GetStats();

    /// <summary>
    /// Dynamically updates governor configuration and force-surge flag.
    /// </summary>
    void Configure(bool? forceSurge, int? surgeThresholdEps, int? benignSampleRate);
}
