namespace Hal9000.Peb.Contracts;

/// <summary>
/// Stateless executor (review #2): holds no cached data, policy, configuration, or retained
/// context. A pure function of an immutable <see cref="ApprovedRequest"/>. Versioned in-interface
/// (review #3) so future revisions add behavior without an IExecutorV2 proliferation. The contract
/// is process-boundary friendly so executors can later run as isolated worker processes (review #7)
/// without changing the pipeline.
/// </summary>
public interface IExecutor
{
    /// <summary>Contract version this executor implements.</summary>
    int Version => 1;

    /// <summary>The runner kind this executor services.</summary>
    RunnerKind Runner { get; }

    /// <summary>True if this executor can handle the given approved request.</summary>
    bool CanHandle(ApprovedRequest request);

    /// <summary>
    /// Execute the already-approved, signature-verified request. Output is streamed live via
    /// <paramref name="output"/>; the terminal <see cref="ExecutionResult"/> is returned.
    /// </summary>
    Task<ExecutionResult> ExecuteAsync(
        ApprovedRequest request,
        ExecutionEnvironment environment,
        IOutputSink output,
        CancellationToken cancellationToken);
}

/// <summary>
/// Ambient parameters for a single execution. Supplied by the Core; never mutated by the executor.
/// (Named "Environment" to avoid collision with System.Threading.ExecutionContext.)
/// </summary>
public sealed record ExecutionEnvironment
{
    public required TokenMode TokenMode { get; init; }
    public required string WorkingDirectory { get; init; }
    public required int TimeoutSeconds { get; init; }
    public required long MaxOutputBytes { get; init; }
    /// <summary>Authenticated interactive session bound into the approved request.</summary>
    public required int TargetSessionId { get; init; }
    public required string ExpectedUserSid { get; init; }
    public IReadOnlyDictionary<string, string>? EnvironmentOverrides { get; init; }
}

/// <summary>Terminal outcome of one execution.</summary>
public sealed record ExecutionResult
{
    public required int ExitCode { get; init; }
    public required TimeSpan Duration { get; init; }
    public required bool TimedOut { get; init; }
    public required bool OutputTruncated { get; init; }
    public required DateTimeOffset StartedAtUtc { get; init; }
    public required DateTimeOffset CompletedAtUtc { get; init; }
}

/// <summary>Sink for live stdout/stderr streaming back to the requesting client.</summary>
public interface IOutputSink
{
    ValueTask EmitAsync(OutputStream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken);
}
