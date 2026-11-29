// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Tum.Trust.Security.Core.Models.Sigma;
using Tum.Siem.Application.Contracts.Detection;

namespace Tum.Siem.Application.Ports.Detection;

/// <summary>
/// Service contract for discovering, compiling, and managing Sigma detection rules.
/// </summary>
public interface ISigmaRuleLoaderService
{
    /// <summary>
    /// Loads all Sigma rules from the configured rules directory.
    /// </summary>
    int LoadAllRules();

    /// <summary>
    /// Registers and compiles a new Sigma rule from YAML definition.
    /// </summary>
    SigmaRule RegisterFromYaml(string yamlContent);

    /// <summary>
    /// Registers an AI-suggested Sigma rule after a stricter gate: detection rules only (no correlations), no
    /// selection made only of wildcards, and a sandbox dry-run in an isolated engine that must not match benign
    /// baseline events. The rule is tagged <c>tum.provenance.ai-suggested</c>.
    /// </summary>
    SigmaRule RegisterAiSuggestedFromYaml(string yamlContent);

    /// <summary>The approved benign corpus shipped with the rules (empty if it is missing or empty).</summary>
    IReadOnlyList<Tum.Trust.Security.Core.Models.Logging.TumLogEntry> GetBenignBaseline();

    /// <summary>
    /// Imports and compiles one or more Sigma rules from an uploaded configuration file (.yml, .yaml, .json, .zip).
    /// </summary>
    UploadSigmaRulesResponse ImportFromFiles(IReadOnlyList<(string FileName, Stream Content)> files);

    /// <summary>
    /// Enables or disables a loaded Sigma rule and persists the toggle state.
    /// </summary>
    bool SetRuleEnabled(string ruleId, bool enabled);

    /// <summary>
    /// Removes a Sigma rule from the engine and deletes any persisted custom rule definition and state.
    /// </summary>
    bool DeleteRule(string ruleId);

    /// <summary>
    /// Gets the absolute directory path where Sigma rules reside.
    /// </summary>
    string? ResolveRulesDirectory();
}
