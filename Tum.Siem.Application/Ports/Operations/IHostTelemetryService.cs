// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Collections.Generic;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

public interface IHostTelemetryService
{
    /// <summary>
    /// Gathers real-time OS-level and process-level performance metrics for the local host node.
    /// Unavailable counters return null rather than synthetic fallbacks.
    /// </summary>
    HostNodeMetrics GetLocalHostMetrics();

    /// <summary>
    /// Lists all registered cluster and agent host nodes.
    /// </summary>
    IReadOnlyList<HostNodeMetrics> GetAllNodes();

    /// <summary>
    /// Registers or updates a remote node's telemetry heartbeat.
    /// </summary>
    void RegisterOrUpdateNode(HostNodeMetrics node);
}
