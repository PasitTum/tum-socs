// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Amazon.EC2;
using Amazon.EC2.Model;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>Siem:Infra:AwsEc2. Off unless Enabled and an AMI or launch template is set.</summary>
public sealed class AwsEc2FleetOptions
{
    public const string SectionName = "Siem:Infra:AwsEc2";

    public bool Enabled { get; set; }
    public string? Region { get; set; }

    /// <summary>Optional endpoint override (a VPC endpoint, or AWS Emulator in tests). Default: the SDK's own resolution.</summary>
    public string? ServiceUrl { get; set; }

    public string? LaunchTemplateId { get; set; }
    public string? ImageId { get; set; }
    public string? SubnetId { get; set; }

    /// <summary>Hard cap per fleet: a typo in DesiredReplicas cannot launch hundreds of instances.</summary>
    public int MaxInstances { get; set; } = 20;

    /// <summary>Empty = any well-formed type.</summary>
    public List<string> AllowedInstanceTypes { get; set; } = new();
}

/// <summary>
/// Scales a fleet of EC2 instances tagged tum:fleet={name}: launches the shortfall or terminates the newest extras.
/// Only instances carrying that tag are ever terminated.
/// </summary>
public sealed class AwsEc2FleetProvisioner
{
    public const string FleetTag = "tum:fleet";
    private static readonly Regex FleetName = new(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex InstanceTypeFormat = new(@"^[a-z0-9-]{1,16}\.[a-z0-9-]{1,16}\z", RegexOptions.Compiled | RegexOptions.CultureInvariant);

    /// <summary>How long an accepted launch/termination overrides what DescribeInstances shows (EC2 is eventually consistent).</summary>
    private static readonly TimeSpan PendingWindow = TimeSpan.FromMinutes(10);

    private readonly IAmazonEC2 _ec2;
    private readonly AwsEc2FleetOptions _options;
    private readonly ConcurrentDictionary<string, FleetState> _fleets = new(StringComparer.Ordinal);

    /// <summary>
    /// Per fleet: a gate so read, mutate and recount are one step (two overlapping calls cannot both launch the full
    /// shortfall), and the ids EC2 accepted but Describe may not reflect yet.
    /// ponytail: in-process only; several server replicas scaling the same fleet need an external lock.
    /// </summary>
    private sealed class FleetState
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public Dictionary<string, DateTime> Launched { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, DateTime> Terminated { get; } = new(StringComparer.Ordinal);
    }

    public AwsEc2FleetProvisioner(IAmazonEC2 ec2, AwsEc2FleetOptions options)
    {
        _ec2 = ec2 ?? throw new ArgumentNullException(nameof(ec2));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public async Task<CloudScaleResult> ScaleAsync(CloudScaleRequest request, CancellationToken cancellationToken)
    {
        string fleet = request.TargetDeploymentName?.Trim() ?? string.Empty;
        string? invalid = Validate(fleet, request);
        if (invalid != null)
        {
            return Result(false, fleet, 0, 0, invalid, "[REJECTED_AWS_EC2_REQUEST]");
        }

        var state = _fleets.GetOrAdd(fleet, _ => new FleetState());
        await state.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await ScaleLockedAsync(fleet, state, request, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            state.Gate.Release();
        }
    }

    private async Task<CloudScaleResult> ScaleLockedAsync(string fleet, FleetState state, CloudScaleRequest request, CancellationToken cancellationToken)
    {
        var live = await CurrentFleetAsync(fleet, state, cancellationToken).ConfigureAwait(false);
        int previous = live.Count;
        int diff = request.DesiredReplicas - previous;

        if (diff > 0)
        {
            var run = new RunInstancesRequest
            {
                MinCount = diff,
                MaxCount = diff,
                InstanceType = new InstanceType(request.InstanceType),
                TagSpecifications =
                [
                    new TagSpecification
                    {
                        ResourceType = ResourceType.Instance,
                        Tags = [new Tag(FleetTag, fleet), new Tag("Name", fleet)]
                    }
                ]
            };
            if (!string.IsNullOrWhiteSpace(_options.LaunchTemplateId))
            {
                run.LaunchTemplate = new LaunchTemplateSpecification { LaunchTemplateId = _options.LaunchTemplateId };
            }
            else
            {
                run.ImageId = _options.ImageId;
            }

            if (!string.IsNullOrWhiteSpace(_options.SubnetId))
            {
                run.SubnetId = _options.SubnetId;
            }

            var launched = await _ec2.RunInstancesAsync(run, cancellationToken).ConfigureAwait(false);
            foreach (var instance in launched.Reservation?.Instances ?? [])
            {
                state.Launched[instance.InstanceId] = DateTime.UtcNow;
            }
        }
        else if (diff < 0)
        {
            var extras = live.OrderByDescending(i => i.Value).Take(-diff).Select(i => i.Key).ToList();
            await _ec2.TerminateInstancesAsync(new TerminateInstancesRequest { InstanceIds = extras }, cancellationToken).ConfigureAwait(false);
            foreach (string id in extras)
            {
                state.Launched.Remove(id);
                state.Terminated[id] = DateTime.UtcNow;
            }
        }

        int current = (await CurrentFleetAsync(fleet, state, cancellationToken).ConfigureAwait(false)).Count;
        return Result(current == request.DesiredReplicas, fleet, previous, current,
            diff == 0 ? $"Fleet '{fleet}' already has {previous} instance(s)." : $"Fleet '{fleet}': {previous} -> {current} instance(s) ({request.InstanceType}).",
            "[AWS_EC2_SDK]");
    }

    private string? Validate(string fleet, CloudScaleRequest request)
    {
        if (!FleetName.IsMatch(fleet))
        {
            return "TargetDeploymentName must be 1-64 letters, digits, '.', '_' or '-'.";
        }

        if (request.DesiredReplicas < 0 || request.DesiredReplicas > _options.MaxInstances)
        {
            return $"DesiredReplicas must be between 0 and {_options.MaxInstances} (Siem:Infra:AwsEc2:MaxInstances).";
        }

        if (!InstanceTypeFormat.IsMatch(request.InstanceType ?? string.Empty)
            || (_options.AllowedInstanceTypes.Count > 0 && !_options.AllowedInstanceTypes.Contains(request.InstanceType!, StringComparer.Ordinal)))
        {
            return $"Instance type '{request.InstanceType}' is not allowed.";
        }

        return null;
    }

    /// <summary>
    /// The fleet as id -> launch time: what Describe shows, plus launches EC2 accepted that it does not show yet, minus
    /// terminations it accepted that still show. Overrides expire once Describe agrees or after PendingWindow.
    /// </summary>
    private async Task<Dictionary<string, DateTime>> CurrentFleetAsync(string fleet, FleetState state, CancellationToken cancellationToken)
    {
        var visible = (await DescribeFleetAsync(fleet, cancellationToken).ConfigureAwait(false))
            .ToDictionary(i => i.InstanceId, i => i.LaunchTime ?? DateTime.UtcNow, StringComparer.Ordinal);
        DateTime cutoff = DateTime.UtcNow - PendingWindow;

        foreach (var (id, at) in state.Launched.ToList())
        {
            if (visible.ContainsKey(id) || at < cutoff)
            {
                state.Launched.Remove(id);
            }
            else
            {
                visible[id] = at;
            }
        }

        foreach (var (id, at) in state.Terminated.ToList())
        {
            if (at < cutoff || !visible.Remove(id))
            {
                state.Terminated.Remove(id);   // Describe agrees now, or the override expired: trust Describe
            }
        }

        return visible;
    }

    /// <summary>Pending and running instances of the fleet (stopping/terminated ones no longer count).</summary>
    private async Task<List<Instance>> DescribeFleetAsync(string fleet, CancellationToken cancellationToken)
    {
        var instances = new List<Instance>();
        var request = new DescribeInstancesRequest
        {
            Filters =
            [
                new Filter($"tag:{FleetTag}", [fleet]),
                new Filter("instance-state-name", ["pending", "running"])
            ]
        };
        do
        {
            var page = await _ec2.DescribeInstancesAsync(request, cancellationToken).ConfigureAwait(false);
            foreach (var reservation in page.Reservations ?? [])
            {
                instances.AddRange(reservation.Instances ?? []);
            }

            request.NextToken = page.NextToken;
        }
        while (!string.IsNullOrEmpty(request.NextToken));

        return instances;
    }

    private static CloudScaleResult Result(bool success, string fleet, int previous, int current, string message, string attribution) => new()
    {
        Success = success,
        Provider = CloudProviderType.AwsEc2,
        TargetName = fleet,
        PreviousReplicas = previous,
        CurrentReplicas = current,
        Message = message,
        ProviderAttribution = attribution
    };
}
