using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Core;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Shared test doubles + builders. No mocking framework — the interfaces in this codebase are
/// small and the point of these tests is to exercise real production types
/// (<see cref="CommandDescriptor"/>, <see cref="ApprovedRequest"/>, <see cref="Dispatch"/>, ...)
/// against hand-written fakes, not to assert on mock call counts.
/// </summary>
internal static class TestFakes
{
    internal static ClientRegistration DemoClient(
        string clientId = "demo-client",
        string executablePath = "*",
        string thumbprint = "DEV",
        IReadOnlyList<string>? capabilities = null) => new()
    {
        ClientId = clientId,
        FriendlyName = "Test Client",
        ExecutablePath = executablePath,
        Publisher = "HAL9000 Test Suite",
        SigningCertThumbprint = thumbprint,
        Capabilities = capabilities ?? new[]
        {
            PebCapabilities.Preview,
            PebCapabilities.Streaming,
            PebCapabilities.PowerShell,
            PebCapabilities.Cmd,
            PebCapabilities.Native
        },
        MinVersion = "0.0.0",
        Enabled = true
    };

    internal static CommandDescriptor Descriptor(
        RunnerKind runner = RunnerKind.Cmd,
        string executable = "cmd.exe",
        IReadOnlyList<string>? arguments = null,
        string workingDirectory = @"C:\Windows\Temp",
        TokenMode tokenMode = TokenMode.UserElevated,
        string reason = "unit test") => new()
    {
        Runner = runner,
        Executable = executable,
        Arguments = arguments ?? new[] { "/c", "echo hi" },
        WorkingDirectory = workingDirectory,
        TokenMode = tokenMode,
        Reason = reason
    };

    internal static Hal9000.Peb.Contracts.Wire.ExecRequest ExecRequest(
        CommandDescriptor? descriptor = null,
        string clientId = "demo-client",
        bool preview = false,
        string reason = "unit test")
    {
        var d = descriptor ?? Descriptor(reason: reason);
        return new Hal9000.Peb.Contracts.Wire.ExecRequest
        {
            RequestId = Guid.NewGuid(),
            ClientId = clientId,
            Runner = d.Runner,
            Executable = d.Executable,
            Arguments = d.Arguments,
            WorkingDirectory = d.WorkingDirectory,
            TokenMode = d.TokenMode,
            Reason = reason,
            Preview = preview
        };
    }
}

/// <summary>Records every call so tests can assert the pipeline never invoked approval/dispatch
/// when it shouldn't have (e.g. preview must short-circuit before approval, review #6).</summary>
internal sealed class RecordingApprovalGateway : IApprovalGateway
{
    public int CallCount { get; private set; }
    public ApprovedRequest? ResultToReturn { get; set; }

    public Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor, Guid requestId, string clientId, int targetSessionId,
        string targetUserSid, CancellationToken cancellationToken)
    {
        CallCount++;
        return Task.FromResult(ResultToReturn);
    }
}

/// <summary>Approval gateway that always throws — used to prove a code path never reaches it.</summary>
internal sealed class ThrowingApprovalGateway : IApprovalGateway
{
    public Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor, Guid requestId, string clientId, int targetSessionId,
        string targetUserSid, CancellationToken cancellationToken)
        => throw new InvalidOperationException(
            "Approval gateway should never be invoked for this scenario.");
}

/// <summary>Executor stub: handles everything, returns a canned successful result.</summary>
internal sealed class FakeExecutor : IExecutor
{
    private readonly RunnerKind _runner;
    private readonly int _exitCode;

    public FakeExecutor(RunnerKind runner = RunnerKind.Cmd, int exitCode = 0)
    {
        _runner = runner;
        _exitCode = exitCode;
    }

    public bool Invoked { get; private set; }

    public RunnerKind Runner => _runner;

    public bool CanHandle(ApprovedRequest request) => request.Descriptor.Runner == _runner;

    public Task<ExecutionResult> ExecuteAsync(
        ApprovedRequest request, ExecutionEnvironment environment, IOutputSink output,
        CancellationToken cancellationToken)
    {
        Invoked = true;
        var now = DateTimeOffset.UtcNow;
        return Task.FromResult(new ExecutionResult
        {
            ExitCode = _exitCode,
            Duration = TimeSpan.FromMilliseconds(5),
            TimedOut = false,
            OutputTruncated = false,
            StartedAtUtc = now,
            CompletedAtUtc = now
        });
    }
}

/// <summary>Output sink that discards everything — Dispatch requires one to construct the buffer.</summary>
internal sealed class NullOutputSink : IOutputSink
{
    public ValueTask EmitAsync(OutputStream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
        => ValueTask.CompletedTask;
}

/// <summary>
/// Phase 6: returns a scripted sequence of <see cref="InteractiveSessionInfo"/> snapshots — one
/// per call to <see cref="GetSessionInfoAsync"/> — sticking on the last entry once exhausted.
/// Lets tests simulate "locked, locked, locked, then unlocked" (a workstation unlocking mid-wait)
/// without touching a single Windows API, exactly what design §14 asks for: platform-specific
/// gathering stays behind <see cref="ISessionInfoProvider"/> so the queue/retry logic in
/// <c>SessionQueueGate</c> can be exercised with a plain in-memory fake.
/// </summary>
internal sealed class ScriptedSessionInfoProvider : ISessionInfoProvider
{
    private readonly IReadOnlyList<InteractiveSessionInfo> _sequence;
    private int _callCount;

    internal ScriptedSessionInfoProvider(params InteractiveSessionInfo[] sequence)
    {
        if (sequence.Length == 0)
            throw new ArgumentException("At least one scripted result is required.", nameof(sequence));
        _sequence = sequence;
    }

    internal int CallCount => _callCount;
    internal int? LastTargetSessionId { get; private set; }
    internal string? LastExpectedUserSid { get; private set; }

    public Task<InteractiveSessionInfo> GetSessionInfoAsync(
        int targetSessionId, string expectedUserSid, CancellationToken cancellationToken)
    {
        LastTargetSessionId = targetSessionId;
        LastExpectedUserSid = expectedUserSid;
        int index = Math.Min(_callCount, _sequence.Count - 1);
        Interlocked.Increment(ref _callCount);
        return Task.FromResult(_sequence[index]);
    }

    public Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken)
        => GetSessionInfoAsync(_sequence[0].SessionId, "S-1-5-21-test", cancellationToken);

    internal static InteractiveSessionInfo Locked() => new()
    {
        SessionId = 1,
        CanDisplayUi = false,
        IsLoggedIn = true,
        IsLocked = true,
        Availability = InteractiveSessionAvailability.Locked,
        UnavailableReason = "The workstation is locked."
    };

    internal static InteractiveSessionInfo Unlocked() => new()
    {
        SessionId = 1,
        CanDisplayUi = true,
        IsLoggedIn = true,
        IsActive = true,
        IsUnlocked = true,
        ShellRunning = true,
        Availability = InteractiveSessionAvailability.ActiveUnlocked
    };
}

/// <summary>Phase 6: queue gate stub for <c>RequestPipeline</c> tests — returns a canned result
/// (or throws) without any real polling, so pipeline tests stay fast and deterministic.</summary>
internal sealed class FakeApprovalQueueGate : IApprovalQueueGate
{
    public InteractiveSessionInfo? ResultToReturn { get; set; } = ScriptedSessionInfoProvider.Unlocked();
    public bool ThrowIfCalled { get; set; }
    public bool InvokeOnQueued { get; set; }
    public InteractiveSessionInfo OnQueuedSnapshot { get; set; } = ScriptedSessionInfoProvider.Locked();
    public int CallCount { get; private set; }
    public int QueueLength { get; set; }

    public async Task<InteractiveSessionInfo?> WaitForDisplayableSessionAsync(
        Guid requestId, string clientId, int targetSessionId, string expectedUserSid,
        CancellationToken cancellationToken,
        Func<InteractiveSessionInfo, CancellationToken, Task>? onQueued = null)
    {
        CallCount++;
        if (ThrowIfCalled)
            throw new InvalidOperationException("Approval queue gate should never be invoked for this scenario.");

        if (InvokeOnQueued && onQueued is not null)
            await onQueued(OnQueuedSnapshot, cancellationToken).ConfigureAwait(false);

        return ResultToReturn;
    }
}

/// <summary>Rate limiter stub for <c>RequestPipeline</c> tests — returns a canned decision without
/// tracking any real windows.</summary>
internal sealed class FakeRateLimiter : IRateLimiter
{
    public RateLimitDecision DecisionToReturn { get; set; } = RateLimitDecision.Allow;
    public int CallCount { get; private set; }

    public RateLimitDecision CheckAndRecord(string clientId, string? userSid, string executable, DateTimeOffset nowUtc)
    {
        CallCount++;
        return DecisionToReturn;
    }
}
