// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Cryptography;
using System.Text;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Pending AI containment proposals and their analyst decisions. AI output can only create proposals; approval needs an
/// authenticated actor and a justification, runs the configured <see cref="IContainmentExecutor"/> (none: recorded as
/// awaiting an executor), and every decision lands in the WORM ledger with the recommendation digest.
/// ponytail: proposals live in memory (capped, oldest decided first evicted); the WORM entries are the durable record.
/// </summary>
public sealed class ContainmentApprovalService : IContainmentApprovalService
{
    public const int MaxProposals = 2_000;
    public const int MinJustificationLength = 10;
    public const int MaxJustificationLength = 1_000;
    private const int BlastRadiusSample = 2_000;

    private readonly Dictionary<string, ContainmentProposalDto> _proposals = new(StringComparer.Ordinal);
    private readonly object _lock = new();
    private readonly ITamperProofLogStorage _storage;
    private readonly IContainmentExecutor? _executor;
    private readonly TimeProvider _time;

    public ContainmentApprovalService(ITamperProofLogStorage storage, IContainmentExecutor? executor = null, TimeProvider? timeProvider = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _executor = executor;
        _time = timeProvider ?? TimeProvider.System;
    }

    public async Task<AiThreatAnalysisResponse> RegisterAsync(AiThreatAnalysisResponse analysis, string? requestedBy, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(analysis);
        if (analysis.ContainmentProposals.Count == 0)
        {
            return analysis;
        }

        var recent = await _storage.GetRecentEntriesAsync(BlastRadiusSample, cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _time.GetUtcNow();
        var registered = analysis.ContainmentProposals.Select(p =>
        {
            int touched = recent.Count(e => Touches(p.Action, p.Target, e));
            return p with
            {
                Id = Guid.NewGuid().ToString("N"),
                Status = ContainmentStatuses.Pending,
                ProposedBy = "ai",
                RequestedBy = requestedBy,
                ProposedAtUtc = now,
                AnalysisPromptSha256 = analysis.PromptSha256,
                RecommendationDigest = Sha256($"{p.Action}|{p.Target}|{p.Reason}|{analysis.PromptSha256}"),
                BlastRadiusEventCount = touched,
                BlastRadius = p.Action switch
                {
                    ContainmentActionKinds.IsolateHost => $"{touched} of the last {recent.Count} events came from host '{p.Target}'; isolating it cuts all of its traffic.",
                    ContainmentActionKinds.RevokeSession => $"{touched} of the last {recent.Count} events were by '{p.Target}'; their sessions and tokens end.",
                    _ => $"{touched} of the last {recent.Count} events involve '{p.Target}'; it would be blocked everywhere."
                },
                DecidedBy = null,
                DecidedAtUtc = null,
                Justification = null,
                Outcome = null
            };
        }).ToList();

        lock (_lock)
        {
            if (_proposals.Count + registered.Count > MaxProposals)
            {
                foreach (var old in _proposals.Values.OrderBy(p => p.Status == ContainmentStatuses.Pending).ThenBy(p => p.ProposedAtUtc)
                             .Take(_proposals.Count + registered.Count - MaxProposals).Select(p => p.Id).ToList())
                {
                    _proposals.Remove(old);
                }
            }

            foreach (var p in registered)
            {
                _proposals[p.Id] = p;
            }
        }

        return analysis with { ContainmentProposals = registered };
    }

    public IReadOnlyList<ContainmentProposalDto> List(string? status = null)
    {
        lock (_lock)
        {
            return _proposals.Values
                .Where(p => status == null || string.Equals(p.Status, status, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(p => p.ProposedAtUtc)
                .ToList();
        }
    }

    public Task<ContainmentProposalDto> ApproveAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: true, cancellationToken);

    public Task<ContainmentProposalDto> RejectAsync(string id, string actor, string justification, CancellationToken cancellationToken = default)
        => DecideAsync(id, actor, justification, approve: false, cancellationToken);

    private async Task<ContainmentProposalDto> DecideAsync(string id, string actor, string justification, bool approve, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            throw new ArgumentException("An authenticated operator is required to decide a containment proposal.");
        }

        string reason = LogText.Sanitize(justification?.Trim());
        if (reason.Length < MinJustificationLength || reason.Length > MaxJustificationLength)
        {
            throw new ArgumentException($"A justification of {MinJustificationLength}-{MaxJustificationLength} characters is required.");
        }

        ContainmentProposalDto proposal;
        lock (_lock)
        {
            if (!_proposals.TryGetValue(id, out var current))
            {
                throw new KeyNotFoundException($"Containment proposal '{id}' was not found.");
            }

            if (current.Status != ContainmentStatuses.Pending)
            {
                throw new InvalidOperationException($"Containment proposal '{id}' was already decided ({current.Status}).");
            }

            // Claimed under the lock: a concurrent second decision sees it as decided.
            proposal = current with
            {
                Status = approve ? ContainmentStatuses.ApprovedAwaitingExecutor : ContainmentStatuses.Rejected,
                DecidedBy = actor,
                DecidedAtUtc = _time.GetUtcNow(),
                Justification = reason
            };
            _proposals[id] = proposal;
        }

        if (approve)
        {
            if (_executor == null)
            {
                proposal = proposal with { Outcome = "Approved and recorded; no SOAR executor is configured, so the action was not executed." };
            }
            else
            {
                ContainmentExecutionResult result;
                try
                {
                    result = await _executor.ExecuteAsync(proposal, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    result = new ContainmentExecutionResult(false, $"Executor error: {ex.Message}");
                }

                proposal = proposal with
                {
                    Status = result.Succeeded ? ContainmentStatuses.Executed : ContainmentStatuses.ExecutionFailed,
                    Outcome = LogText.Sanitize(result.Detail)
                };
            }
        }
        else
        {
            proposal = proposal with { Outcome = "Rejected; no action taken." };
        }

        lock (_lock)
        {
            _proposals[id] = proposal;
        }

        await _storage.AppendEntryAsync(new TumLogEntry
        {
            EventName = approve ? "CONTAINMENT.APPROVED" : "CONTAINMENT.REJECTED",
            StandardAction = approve ? "CONTAINMENT.APPROVED" : "CONTAINMENT.REJECTED",
            Category = LogCategory.AuditTrail,
            Severity = "Warning",
            ApplicationName = "TUM-SIEM-Containment",
            UserId = actor,
            TimestampUtc = proposal.DecidedAtUtc ?? _time.GetUtcNow(),
            PayloadSanitized =
                $"proposal={proposal.Id} action={proposal.Action} target={LogText.Sanitize(proposal.Target)} status={proposal.Status} " +
                $"digest={proposal.RecommendationDigest} analysisPromptSha256={proposal.AnalysisPromptSha256} " +
                $"justification=\"{reason}\" outcome=\"{proposal.Outcome}\""
        }, cancellationToken).ConfigureAwait(false);

        return proposal;
    }

    private static bool Touches(string action, string target, TumLogEntry e) => action switch
    {
        ContainmentActionKinds.IsolateHost => e.ApplicationName.Contains(target, StringComparison.OrdinalIgnoreCase) ||
                                              string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase),
        ContainmentActionKinds.RevokeSession => string.Equals(e.UserId, target, StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(e.ClientIp, target, StringComparison.OrdinalIgnoreCase) ||
             e.PayloadSanitized.Contains(target, StringComparison.OrdinalIgnoreCase)
    };

    private static string Sha256(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
}
