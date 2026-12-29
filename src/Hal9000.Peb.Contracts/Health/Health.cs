namespace Hal9000.Peb.Contracts.Health;

/// <summary>Coarse health state of a component or the broker overall.</summary>
public enum HealthState
{
    Healthy,
    Degraded,
    Unavailable
}

/// <summary>Health of a single named component.</summary>
public sealed record ComponentHealth
{
    public required string Name { get; init; }
    public required HealthState State { get; init; }
    public string? Detail { get; init; }
    public DateTimeOffset? LastHeartbeatUtc { get; init; }
}

/// <summary>
/// Administrative, read-only snapshot (review #5). Exposed on a separate admin control channel —
/// NEVER to AI clients — and contains no privileged functionality, only operational visibility.
/// </summary>
public sealed record BrokerHealth
{
    public required HealthState Overall { get; init; }
    public required DateTimeOffset GeneratedAtUtc { get; init; }

    public required ComponentHealth Core { get; init; }
    public required ComponentHealth Helper { get; init; }
    public required ComponentHealth NamedPipe { get; init; }
    public required ComponentHealth AuditSubsystem { get; init; }

    public required bool ConfigurationValid { get; init; }
    public required int RegisteredClientCount { get; init; }
    public required int PendingRequestCount { get; init; }
    public required IReadOnlyList<string> AvailableExecutors { get; init; }

    public DateTimeOffset? LastSuccessfulExecutionUtc { get; init; }
    public DateTimeOffset? LastFailureUtc { get; init; }
    public string? LastFailureDetail { get; init; }
}

/// <summary>Supplies the administrative health snapshot. Implemented in the Core.</summary>
public interface IHealthProvider
{
    BrokerHealth GetHealth();
}
