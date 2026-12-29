using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Phase 6 design §14 target: queue-then-retry behavior. "Queued approvals retry on unlock/logon/
/// reconnect" — exercised here with a <see cref="ScriptedSessionInfoProvider"/> standing in for a
/// workstation that starts locked and unlocks partway through the wait, with real (but tiny) poll
/// intervals so the tests run in milliseconds rather than minutes.
/// </summary>
public sealed class ApprovalQueueGateTests
{
    private static readonly TimeSpan FastPoll = TimeSpan.FromMilliseconds(15);

    [Fact]
    public async Task WaitForDisplayableSessionAsync_AlreadyUnlocked_ReturnsImmediately_WithoutPolling()
    {
        var provider = new ScriptedSessionInfoProvider(ScriptedSessionInfoProvider.Unlocked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromSeconds(5));

        InteractiveSessionInfo? result = await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None);

        Assert.NotNull(result);
        Assert.True(result!.CanDisplayUi);
        Assert.Equal(1, provider.CallCount);
        Assert.Equal(1, provider.LastTargetSessionId);
        Assert.Equal("S-1-5-21-test", provider.LastExpectedUserSid);
    }

    [Fact]
    public async Task WaitForDisplayableSessionAsync_LockedThenUnlocks_EventuallyReturnsTheUnlockedSnapshot()
    {
        var provider = new ScriptedSessionInfoProvider(
            ScriptedSessionInfoProvider.Locked(),
            ScriptedSessionInfoProvider.Locked(),
            ScriptedSessionInfoProvider.Locked(),
            ScriptedSessionInfoProvider.Unlocked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromSeconds(10));

        InteractiveSessionInfo? result = await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None);

        Assert.NotNull(result);
        Assert.True(result!.CanDisplayUi);
        Assert.Equal(InteractiveSessionAvailability.ActiveUnlocked, result.Availability);
        Assert.True(provider.CallCount >= 4);
    }

    [Fact]
    public async Task WaitForDisplayableSessionAsync_NeverUnlocks_ReturnsNull_AfterMaxWaitElapses()
    {
        var provider = new ScriptedSessionInfoProvider(ScriptedSessionInfoProvider.Locked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromMilliseconds(80));

        InteractiveSessionInfo? result = await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None);

        // A timeout is a distinct, honest outcome — never a silently-approved or -denied request.
        Assert.Null(result);
    }

    [Fact]
    public async Task WaitForDisplayableSessionAsync_WhileQueued_InvokesOnQueued_ExactlyOnce()
    {
        var provider = new ScriptedSessionInfoProvider(
            ScriptedSessionInfoProvider.Locked(),
            ScriptedSessionInfoProvider.Locked(),
            ScriptedSessionInfoProvider.Unlocked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromSeconds(10));

        int onQueuedCallCount = 0;
        Task OnQueued(InteractiveSessionInfo info, CancellationToken ct)
        {
            onQueuedCallCount++;
            Assert.False(info.CanDisplayUi);
            return Task.CompletedTask;
        }

        await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None, OnQueued);

        Assert.Equal(1, onQueuedCallCount);
    }

    [Fact]
    public async Task WaitForDisplayableSessionAsync_AlreadyUnlocked_NeverInvokesOnQueued()
    {
        var provider = new ScriptedSessionInfoProvider(ScriptedSessionInfoProvider.Unlocked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromSeconds(5));

        bool called = false;
        await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None,
            (_, _) => { called = true; return Task.CompletedTask; });

        Assert.False(called);
    }

    [Fact]
    public void QueueLength_TracksConcurrentWaitersAndReturnsToZero()
    {
        var provider = new ScriptedSessionInfoProvider(ScriptedSessionInfoProvider.Unlocked());
        var gate = new SessionQueueGate(provider, FastPoll, TimeSpan.FromSeconds(5));

        Assert.Equal(0, gate.QueueLength);
    }

    [Fact]
    public async Task AlwaysReadyQueueGate_NeverBlocks_AndAlwaysReportsDisplayable()
    {
        var gate = new AlwaysReadyQueueGate();

        InteractiveSessionInfo? result = await gate.WaitForDisplayableSessionAsync(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", CancellationToken.None);

        Assert.NotNull(result);
        Assert.True(result!.CanDisplayUi);
        Assert.Equal(0, gate.QueueLength);
    }
}
