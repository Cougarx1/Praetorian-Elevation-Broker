using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ClientSessionProviderTests
{
    private const string Sid = "S-1-5-21-1-2-3-1001";
    private sealed class Provider(InteractiveSessionInfo info, bool throws = false) : ISessionInfoProvider
    {
        public (int Session, string Sid)? Observed;
        public Task<InteractiveSessionInfo> GetSessionInfoAsync(int targetSessionId, string expectedUserSid,
            CancellationToken cancellationToken)
        {
            Observed = (targetSessionId, expectedUserSid);
            if (throws) throw new IOException("Authenticated Helper unavailable");
            return Task.FromResult(info);
        }
        public Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken)
            => throw new InvalidOperationException("Ambient session lookup must never authorize a client");
    }

    private static InteractiveSessionInfo Active(int session = 37) => new()
    {
        SessionId = session, IsLoggedIn = true, IsActive = true,
        Availability = InteractiveSessionAvailability.ActiveUnlocked, CanDisplayUi = true
    };

    [Fact]
    public async Task ProductionSessionQuery_UsesExactAuthenticatedSessionAndSid()
    {
        var provider = new Provider(Active());
        Assert.Null(await ClientIdentityVerifier.CheckSessionAsync(37, Sid, provider, CancellationToken.None));
        Assert.Equal((37, Sid), provider.Observed);
    }

    [Fact]
    public async Task LockedActiveSession_CanConnectButExistingQueueStillGatesApproval()
    {
        var provider = new Provider(Active() with {
            IsLocked = true, CanDisplayUi = false, Availability = InteractiveSessionAvailability.Locked });
        Assert.Null(await ClientIdentityVerifier.CheckSessionAsync(37, Sid, provider, CancellationToken.None));
    }

    [Theory]
    [InlineData(38, true, true, InteractiveSessionAvailability.ActiveUnlocked)]
    [InlineData(37, false, true, InteractiveSessionAvailability.ActiveUnlocked)]
    [InlineData(37, true, false, InteractiveSessionAvailability.Disconnected)]
    [InlineData(37, true, true, InteractiveSessionAvailability.Unknown)]
    public async Task WrongOrUnavailableSession_FailsClosed(int session, bool loggedIn, bool active,
        InteractiveSessionAvailability availability)
    {
        var provider = new Provider(Active(session) with {
            IsLoggedIn = loggedIn, IsActive = active, Availability = availability });
        Assert.NotNull(await ClientIdentityVerifier.CheckSessionAsync(37, Sid, provider, CancellationToken.None));
    }

    [Fact]
    public async Task ProviderFailure_DoesNotFallBackToLocalSessionLookup()
        => Assert.NotNull(await ClientIdentityVerifier.CheckSessionAsync(37, Sid,
            new Provider(Active(), throws: true), CancellationToken.None));

    [Theory]
    [InlineData(null, Sid)]
    [InlineData(0, Sid)]
    [InlineData(37, null)]
    [InlineData(37, "")]
    public async Task MissingIdentity_DeniedWithoutCallingProvider(int? session, string? sid)
    {
        var provider = new Provider(Active());
        Assert.NotNull(await ClientIdentityVerifier.CheckSessionAsync(session, sid, provider, CancellationToken.None));
        Assert.Null(provider.Observed);
    }
}
