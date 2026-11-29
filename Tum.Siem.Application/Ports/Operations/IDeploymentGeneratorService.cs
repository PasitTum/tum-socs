// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.


using Tum.Siem.Application.Contracts.Operations;
namespace Tum.Siem.Application.Ports.Operations;

public interface IDeploymentGeneratorService
{
    /// <summary>
    /// Generates structured deployment manifests and architecture blueprints for the requested scale tier.
    /// </summary>
    DeploymentBundleResponse GenerateBundle(DeploymentConfigDto config);

    /// <summary>
    /// Packages all generated manifests, configurations, and bootstrap scripts into an in-memory ZIP archive.
    /// </summary>
    Task<byte[]> GenerateZipArchiveAsync(DeploymentConfigDto config);
}
