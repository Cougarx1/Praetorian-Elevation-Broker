using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Phase 6 design instruction: "do not allow an untrusted or broken client to spam infinite
/// approval requests." Covers the three independent dimensions (client, SID, executable) and both
/// windows (burst, per-minute).
/// </summary>
public sealed class RateLimiterTests
{
    private static readonly DateTimeOffset Epoch = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void CheckAndRecord_UnderAllLimits_IsAllowed()
    {
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 5, PerMinutePerClient = 30, PerMinutePerExecutable = 30, PerMinutePerSid = 30
        });

        var decision = limiter.CheckAndRecord("client-a", "S-1-5-21-sid", "cmd.exe", Epoch);

        Assert.True(decision.Allowed);
        Assert.Null(decision.Reason);
    }

    [Fact]
    public void CheckAndRecord_ExceedingBurstSize_ForSameClient_IsDenied()
    {
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 3, BurstWindow = TimeSpan.FromSeconds(5),
            PerMinutePerClient = 1000, PerMinutePerExecutable = 1000, PerMinutePerSid = 1000
        });

        RateLimitDecision last = RateLimitDecision.Allow;
        for (int i = 0; i < 4; i++)
        {
            last = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch.AddMilliseconds(i));
        }

        Assert.False(last.Allowed);
        Assert.Contains("Burst limit exceeded", last.Reason);
    }

    [Fact]
    public void CheckAndRecord_ExceedingPerMinuteLimit_AfterBurstWindowPasses_IsDenied()
    {
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 100, BurstWindow = TimeSpan.FromMilliseconds(1),   // effectively disabled
            PerMinutePerClient = 3, PerMinutePerExecutable = 1000, PerMinutePerSid = 1000
        });

        // Space requests far enough apart that the (tiny) burst window never trips, so only the
        // per-minute-per-client ceiling is under test.
        RateLimitDecision last = RateLimitDecision.Allow;
        for (int i = 0; i < 4; i++)
        {
            last = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch.AddSeconds(i));
        }

        Assert.False(last.Allowed);
        Assert.Contains("Rate limit exceeded", last.Reason);
    }

    [Fact]
    public void CheckAndRecord_DifferentClients_DoNotShareEachOthersBudget()
    {
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 1, BurstWindow = TimeSpan.FromSeconds(5),
            PerMinutePerClient = 1000, PerMinutePerExecutable = 1000, PerMinutePerSid = 1000
        });

        // client-b targets a different executable so the shared executable dimension can't be
        // what allows or denies it — only the per-client dimension is under test here.
        var forClientA1 = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch);
        var forClientA2 = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch.AddMilliseconds(1));
        var forClientB1 = limiter.CheckAndRecord("client-b", null, "notepad.exe", Epoch.AddMilliseconds(2));

        Assert.True(forClientA1.Allowed);
        Assert.False(forClientA2.Allowed);   // client-a already burst-limited
        Assert.True(forClientB1.Allowed);    // client-b has its own, untouched budget
    }

    [Fact]
    public void CheckAndRecord_DifferentClientsSameExecutable_TripsTheExecutableDimension()
    {
        // Distinct clients so each has its own fresh client-budget; only the shared executable
        // dimension is tight enough to trip, proving the executable ceiling applies across
        // clients (a swarm of distinct/spoofed client IDs hammering the same target still gets
        // caught) rather than being silently scoped per-client.
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 1, BurstWindow = TimeSpan.FromSeconds(5),
            PerMinutePerClient = 1000, PerMinutePerExecutable = 1000, PerMinutePerSid = 1000
        });

        var first = limiter.CheckAndRecord("client-a", null, "powershell.exe", Epoch);
        var second = limiter.CheckAndRecord("client-b", null, "powershell.exe", Epoch.AddMilliseconds(1));

        Assert.True(first.Allowed);
        Assert.False(second.Allowed);
        Assert.Contains("exe:powershell.exe", second.Reason);
    }

    [Fact]
    public void CheckAndRecord_NullUserSid_IsSkippedInTheSidDimension_WithoutThrowing()
    {
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions { BurstSize = 1 });

        var decision = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch);

        Assert.True(decision.Allowed);
    }

    [Fact]
    public void CheckAndRecord_RejectedAttempts_StillCountAgainstTheWindow()
    {
        // A client sitting at the ceiling and repeatedly retrying must not get a free pass —
        // rejected attempts are recorded too, so retrying faster never helps it slip through.
        var limiter = new SlidingWindowRateLimiter(new RateLimitOptions
        {
            BurstSize = 1, BurstWindow = TimeSpan.FromSeconds(5),
            PerMinutePerClient = 1000, PerMinutePerExecutable = 1000, PerMinutePerSid = 1000
        });

        limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch);
        var second = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch.AddMilliseconds(1));
        var third = limiter.CheckAndRecord("client-a", null, "cmd.exe", Epoch.AddMilliseconds(2));

        Assert.False(second.Allowed);
        Assert.False(third.Allowed);
    }
}
