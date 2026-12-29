using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 2c executor proxy: delegates process launch to the Helper (LocalSystem) over the control
/// pipe so approved processes run in the interactive user's session under the correct token.
/// <para>
/// <see cref="CanHandle"/> returns <see langword="true"/> for all approved requests when the Helper
/// is available. It is registered as the first (and only) executor in <c>Program.cs</c> when the
/// Helper path is active, so direct executors are not consulted.
/// </para>
/// <para>
/// <see cref="Runner"/> returns <see cref="RunnerKind.Native"/> as an informational sentinel;
/// routing is driven entirely by <see cref="CanHandle"/>, not <see cref="Runner"/>.
/// </para>
/// </summary>
internal sealed class HelperExecutorProxy : IExecutor
{
    private readonly HelperClient _helper;

    // Informational only — CanHandle drives selection, not Runner.
    public RunnerKind Runner => RunnerKind.Native;

    internal HelperExecutorProxy(HelperClient helper)
    {
        _helper = helper;
    }

    /// <summary>Accepts all approved requests when the Helper is active.</summary>
    public bool CanHandle(ApprovedRequest request) => true;

    public async Task<ExecutionResult> ExecuteAsync(
        ApprovedRequest      approved,
        ExecutionEnvironment environment,
        IOutputSink          output,
        CancellationToken    cancellationToken)
    {
        var startedAt = DateTimeOffset.UtcNow;

        var cmd = new LaunchProcessCommand
        {
            RequestId        = approved.RequestId,
            Nonce            = approved.Nonce,
            TokenMode        = approved.Descriptor.TokenMode,
            TargetSessionId  = approved.TargetSessionId,
            ExpectedUserSid  = approved.TargetUserSid,
            Executable       = approved.Descriptor.Executable,
            Arguments        = approved.Descriptor.Arguments,
            WorkingDirectory = approved.Descriptor.WorkingDirectory,
            TimeoutSeconds   = environment.TimeoutSeconds,
            MaxOutputBytes   = environment.MaxOutputBytes,
            ApprovalId       = approved.ApprovalId
        };

        HelperResult result = await _helper.SendCommandAsync(
            cmd,
            onChunk: (chunk, ct) =>
                output.EmitAsync(
                    chunk.Stream,
                    Convert.FromBase64String(chunk.DataBase64).AsMemory(),
                    ct).AsTask(),
            cancellationToken).ConfigureAwait(false);

        var completedAt = DateTimeOffset.UtcNow;

        return new ExecutionResult
        {
            ExitCode        = result.ExitCode ?? -1,
            Duration        = completedAt - startedAt,
            // TimedOut when the Helper reported failure but no exit code came back.
            TimedOut        = !result.Success && result.ExitCode is null,
            OutputTruncated = result.OutputTruncated ?? false,
            StartedAtUtc    = startedAt,
            CompletedAtUtc  = completedAt
        };
    }
}
