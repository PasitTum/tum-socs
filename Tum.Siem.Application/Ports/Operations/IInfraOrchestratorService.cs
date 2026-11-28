// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Licensed under the Apache License, Version 2.0. See LICENSE in the project root for license information.

using System.Threading;
using System.Threading.Tasks;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

public interface IInfraOrchestratorService
{
    /// <summary>
    /// Scales target container deployments or cloud instances across Kubernetes, AWS EC2, or VM fleets.
    /// </summary>
    Task<CloudScaleResult> ScaleAsync(CloudScaleRequest request, CancellationToken cancellationToken = default);

    /// <summary>
    /// Executes an allowlisted safe diagnostic action on the local host node without invoking a shell.
    /// </summary>
    Task<HostCommandResult> ExecuteHostCommandAsync(HostCommandRequest request, CancellationToken cancellationToken = default);
}
