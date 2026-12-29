using Hal9000.Peb.Contracts.Session;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Phase 6 design §14 target: the availability DECISION must be testable without touching a
/// single Windows API — that is the entire point of separating <see cref="SessionRawFacts"/>
/// (platform-specific gathering) from <see cref="SessionAvailabilityEvaluator"/> (pure function).
/// Every test here hand-constructs <see cref="SessionRawFacts"/> directly; none of them touch
/// <c>SessionInspector</c>, <c>HelperSessionInfoProvider</c>, or <c>LocalSessionInfoProvider</c>.
/// </summary>
public sealed class SessionAvailabilityEvaluatorTests
{
    private static SessionRawFacts UnlockedConsoleFacts() => new()
    {
        SessionId = 1,
        SessionExists = true,
        UserName = "commodore",
        DomainName = "HAL9000",
        WinStationName = "Console",
        ConnectState = SessionConnectState.Active,
        IsRemoteProtocol = false,
        IsLocked = false,
        ShellRunning = true
    };

    [Fact]
    public void Evaluate_UnlockedActiveConsoleWithShell_IsActiveUnlocked_AndCanDisplayUi()
    {
        var info = SessionAvailabilityEvaluator.Evaluate(UnlockedConsoleFacts());

        Assert.True(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.ActiveUnlocked, info.Availability);
        Assert.True(info.IsUnlocked);
        Assert.False(info.IsLocked);
        Assert.Null(info.UnavailableReason);
    }

    [Fact]
    public void Evaluate_NoSessionAtAll_IsLoggedOff_AndCannotDisplayUi()
    {
        var facts = new SessionRawFacts { SessionExists = false, SessionId = -1 };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.LoggedOff, info.Availability);
        Assert.False(info.IsLoggedIn);
        Assert.NotNull(info.UnavailableReason);
    }

    [Fact]
    public void Evaluate_DetectionErrorSet_IsUnknown_AndFailsClosed()
    {
        var facts = UnlockedConsoleFacts() with { DetectionError = "WTSQuerySessionInformationW failed" };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Unknown, info.Availability);
        Assert.Contains("WTSQuerySessionInformationW failed", info.UnavailableReason);
    }

    [Fact]
    public void Evaluate_ConsoleDisconnected_IsDisconnected_NotRemoteDisconnected()
    {
        var facts = UnlockedConsoleFacts() with { ConnectState = SessionConnectState.Disconnected, IsRemoteProtocol = false };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Disconnected, info.Availability);
    }

    [Fact]
    public void Evaluate_RemoteDisconnected_IsRemoteDisconnected()
    {
        var facts = UnlockedConsoleFacts() with
        {
            ConnectState = SessionConnectState.Disconnected,
            IsRemoteProtocol = true,
            WinStationName = "RDP-Tcp#3"
        };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.RemoteDisconnected, info.Availability);
        Assert.True(info.IsRemote);
    }

    [Fact]
    public void Evaluate_ActiveUnlockedRdpSessionWithShell_CanDisplayUi()
    {
        var facts = UnlockedConsoleFacts() with
        {
            IsRemoteProtocol = true,
            WinStationName = "RDP-Tcp#12",
            ConnectState = SessionConnectState.Active
        };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);
        Assert.True(info.CanDisplayUi);
        Assert.True(info.IsRemote);
        Assert.False(info.IsConsole);
        Assert.Equal(InteractiveSessionAvailability.ActiveUnlocked, info.Availability);
    }

    [Fact]
    public void Evaluate_ExplicitlyLocked_CannotDisplayUi_AndIsLocked()
    {
        var facts = UnlockedConsoleFacts() with { IsLocked = true };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Locked, info.Availability);
        Assert.True(info.IsLocked);
        Assert.False(info.IsUnlocked);
    }

    /// <summary>
    /// The single most important fail-closed rule in Phase 6: an UNDETERMINED lock state (the
    /// provider could not tell) must be treated exactly like locked, never like unlocked. This is
    /// what "prefer explicit denial or queueing over unsafe assumptions" means in code.
    /// </summary>
    [Fact]
    public void Evaluate_UndeterminedLockState_TreatedAsLocked_NotAsUnlocked()
    {
        var facts = UnlockedConsoleFacts() with { IsLocked = null };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Unknown, info.Availability);
        Assert.True(info.IsLocked);
        Assert.False(info.IsUnlocked);
        Assert.Contains("fail closed", info.UnavailableReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Evaluate_NoShellRunning_IsShellUnavailable()
    {
        var facts = UnlockedConsoleFacts() with { ShellRunning = false };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.ShellUnavailable, info.Availability);
    }

    [Fact]
    public void Evaluate_NotActiveConnectState_WithShellAndUnlocked_IsHeadless()
    {
        var facts = UnlockedConsoleFacts() with { ConnectState = SessionConnectState.Idle };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Headless, info.Availability);
    }

    [Fact]
    public void Evaluate_LockedTakesPrecedenceOver_MissingShell()
    {
        // Both conditions are individually disqualifying; locked must be reported (it's checked
        // first) rather than shell-missing, so operators diagnosing a queued request see the
        // actual blocking reason instead of an incidental one.
        var facts = UnlockedConsoleFacts() with { IsLocked = true, ShellRunning = false };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.Equal(InteractiveSessionAvailability.Locked, info.Availability);
    }

    [Fact]
    public void Evaluate_SessionIdAndUserDomain_ArePreservedOnTheVerdict()
    {
        var facts = UnlockedConsoleFacts() with { SessionId = 7, UserName = "alice", DomainName = "CONTOSO" };
        var info = SessionAvailabilityEvaluator.Evaluate(facts);

        Assert.Equal(7, info.SessionId);
        Assert.Equal("alice", info.UserName);
        Assert.Equal("CONTOSO", info.DomainName);
    }

    [Fact]
    public void Unavailable_FactoryMethod_NeverAllowsDisplayUi()
    {
        var info = InteractiveSessionInfo.Unavailable("Helper unreachable.");

        Assert.False(info.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.Unknown, info.Availability);
        Assert.Equal("Helper unreachable.", info.UnavailableReason);
    }
}
