// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Log.Tests.Harnesses;

public sealed record LoadTestScenario
{
    public int TargetEps { get; init; } = 20_000;
    public int DurationSeconds { get; init; } = 10;
    public int RampUpSeconds { get; init; } = 3;
    public string TrafficProfile { get; init; } = "MixedSecurityAndWebTraffic";
}

public sealed record LoadTestRunResult
{
    public string AttributionTag { get; init; } = "[SYNTHETIC_HARNESS]";
    public string TestId { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset CompletedAtUtc { get; init; }
    public bool PersistentDiskFlushEnabled { get; init; } = false;
    public int TargetEps { get; init; }
    public double? AchievedMaxEps { get; init; }
    public double AverageEps { get; init; }
    public long TotalEventsSent { get; init; }
    public long TotalEventsIngested { get; init; }
    public long TotalDropped { get; init; }
    public double LatencyP50Ms { get; init; }
    public double LatencyP90Ms { get; init; }
    public double LatencyP99Ms { get; init; }
    public double? PeakCpuPercent { get; init; }
    public long PeakMemoryBytes { get; init; }
    public bool IsTargetSustained { get; init; }
    public string Verdict { get; init; } = "[SYNTHETIC_HARNESS] UNCERTIFIED";
}

public sealed record InfraReadinessCertificate
{
    public string AttributionTag { get; init; } = "[SYNTHETIC_HARNESS]";
    public string CertificateId { get; init; } = $"TUM-SYNTH-IRC-{DateTime.UtcNow:yyyyMMdd}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}";
    public DateTimeOffset IssuedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string TargetSystemName { get; init; } = "[SYNTHETIC_HARNESS] TUM-OpenSIEM In-Memory RingBuffer";
    public string EvaluationVerdict { get; init; } = "[SYNTHETIC_HARNESS] UNCERTIFIED_IN_MEMORY_ONLY";
    public double TestedThroughputEps { get; init; }
    public int? EstimatedConcurrentCapacity { get; init; }
    public double LatencyP99Ms { get; init; }
    public double? StorageIopsCapacity { get; init; }
    public IReadOnlyList<string> VerifiedCapabilities { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> Recommendations { get; init; } = Array.Empty<string>();
    public string CryptographicAttestationHash { get; init; } = string.Empty;
}
