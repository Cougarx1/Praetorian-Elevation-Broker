using Hal9000.Peb.Contracts;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>Design §14 target: "ClientRegistry" (review #9) — a pure lookup table over
/// configured clients. Authenticode/path/session enforcement lives in
/// <see cref="ClientIdentityVerifier"/>, not here; these tests stay scoped to lookup behavior.</summary>
public sealed class ClientRegistryTests
{
    [Fact]
    public void Load_FromConfig_FindsARegisteredClientById()
    {
        var config = new PebConfig
        {
            Clients =
            [
                TestFakes.DemoClient(clientId: "ai-agent-1"),
                TestFakes.DemoClient(clientId: "ai-agent-2")
            ]
        };

        var registry = ClientRegistry.Load(config);

        Assert.Equal(2, registry.Count);
        Assert.NotNull(registry.Find("ai-agent-1"));
        Assert.Equal("ai-agent-1", registry.Find("ai-agent-1")!.ClientId);
    }

    [Fact]
    public void Find_IsCaseInsensitive_OnClientId()
    {
        var config = new PebConfig { Clients = [TestFakes.DemoClient(clientId: "Ai-Agent-1")] };
        var registry = ClientRegistry.Load(config);

        Assert.NotNull(registry.Find("ai-agent-1"));
        Assert.NotNull(registry.Find("AI-AGENT-1"));
    }

    [Fact]
    public void Find_ReturnsNull_ForAnUnregisteredClientId()
    {
        var registry = ClientRegistry.Load(new PebConfig { Clients = [TestFakes.DemoClient(clientId: "known")] });

        Assert.Null(registry.Find("unknown-client"));
    }

    [Fact]
    public void Load_WithNoClients_ProducesAnEmptyRegistry()
    {
        var registry = ClientRegistry.Load(new PebConfig { Clients = [] });

        Assert.Equal(0, registry.Count);
        Assert.Null(registry.Find("anything"));
    }

    [Fact]
    public void LoadOrDefault_SeedsTheDemoClient_ForDevAndEmergencyRecoveryOnly()
    {
        var registry = ClientRegistry.LoadOrDefault();
        var demo = registry.Find("demo-client");

        Assert.NotNull(demo);
        // The dev bypasses must be explicit, not silently inherited by real registrations.
        Assert.Equal("*", demo!.ExecutablePath);
        Assert.Equal("DEV", demo.SigningCertThumbprint);
    }

    [Fact]
    public void Load_PreservesDisabledFlag_SoConnectionHandlerCanRejectDisabledClients()
    {
        var config = new PebConfig { Clients = [TestFakes.DemoClient(clientId: "retired") with { Enabled = false }] };
        var registry = ClientRegistry.Load(config);

        Assert.False(registry.Find("retired")!.Enabled);
    }
}
