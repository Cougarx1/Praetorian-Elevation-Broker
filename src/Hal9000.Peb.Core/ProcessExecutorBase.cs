using System.Diagnostics;
using System.Text;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Shared process-launch logic for all in-process executors (Phase 2a).
/// Phase 2a runs every approved command in Core's own token context (the developer's interactive
/// user). Phase 2c replaces <see cref="LaunchAsync"/> with CreateProcessAsUser via the Helper to
/// obtain the interactive user's linked-elevated token.
/// </summary>
internal abstract class ProcessExecutorBase : IExecutor
{
    public abstract RunnerKind Runner { get; }

    public virtual bool CanHandle(ApprovedRequest request) => request.Descriptor.Runner == Runner;

    /// <summary>Resolve the actual filesystem path of the process to launch.</summary>
    protected abstract string ResolveExecutable(CommandDescriptor descriptor);

    /// <summary>Resolve the ordered argument list to pass to the process.</summary>
    protected abstract IReadOnlyList<string> ResolveArguments(CommandDescriptor descriptor);

    public async Task<ExecutionResult> ExecuteAsync(
        ApprovedRequest request,
        ExecutionEnvironment environment,
        IOutputSink output,
        CancellationToken cancellationToken)
    {
        string exe = ResolveExecutable(request.Descriptor);
        IReadOnlyList<string> args = ResolveArguments(request.Descriptor);

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = environment.WorkingDirectory,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        foreach (string arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        if (environment.EnvironmentOverrides is not null)
        {
            foreach (var (key, value) in environment.EnvironmentOverrides)
            {
                psi.Environment[key] = value;
            }
        }

        var startedAt = DateTimeOffset.UtcNow;
        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"Process.Start returned null for '{exe}'.");

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (environment.TimeoutSeconds > 0)
        {
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(environment.TimeoutSeconds));
        }

        var state = new PumpState(environment.MaxOutputBytes);

        // Pump both streams concurrently; serialization of pipe writes is handled by PipeOutputSink.
        var stdoutTask = PumpAsync(process.StandardOutput, OutputStream.Stdout, output, state, timeoutCts.Token);
        var stderrTask = PumpAsync(process.StandardError,  OutputStream.Stderr,  output, state, timeoutCts.Token);

        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Timeout (not an external cancel): kill the process tree.
            timedOut = true;
            try { process.Kill(entireProcessTree: true); } catch { /* best-effort */ }
        }

        // Drain remaining output. When the process is killed on timeout the stream readers see
        // a cancelled token; swallow those specific exceptions so the result is still returned.
        try
        {
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (timedOut)
        {
            // Expected: pump tasks were cancelled because the timeout fired.
        }

        var completedAt = DateTimeOffset.UtcNow;
        int exitCode = timedOut ? -1 : (process.HasExited ? process.ExitCode : -1);

        return new ExecutionResult
        {
            ExitCode      = exitCode,
            Duration      = completedAt - startedAt,
            TimedOut      = timedOut,
            OutputTruncated = state.Truncated,
            StartedAtUtc  = startedAt,
            CompletedAtUtc = completedAt
        };
    }

    private static async Task PumpAsync(
        StreamReader reader,
        OutputStream stream,
        IOutputSink sink,
        PumpState state,
        CancellationToken ct)
    {
        char[] buffer = new char[4096];
        int read;
        while ((read = await reader.ReadAsync(buffer, ct).ConfigureAwait(false)) > 0)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(buffer, 0, read);
            long newTotal = Interlocked.Add(ref state.TotalBytes, (long)bytes.Length);
            if (newTotal > state.MaxBytes)
            {
                state.Truncated = true;
                // Continue draining the stream so the process is not blocked on a full buffer,
                // but stop forwarding to the sink.
                continue;
            }
            await sink.EmitAsync(stream, bytes, ct).ConfigureAwait(false);
        }
    }
}

/// <summary>Thread-safe counters shared between the concurrent stdout/stderr pump tasks.</summary>
internal sealed class PumpState
{
    public long TotalBytes;   // accessed via Interlocked
    public volatile bool Truncated;
    public readonly long MaxBytes;

    public PumpState(long maxBytes) => MaxBytes = maxBytes;
}
