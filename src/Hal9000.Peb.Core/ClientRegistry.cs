using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Lookup over registered clients (review #9). Phase 3 loads clients from <see cref="PebConfig"/>
/// (a JSON file), replacing the hard-coded demo entry. Phase 4 adds write-restriction to the
/// config file (<see cref="PebAcl"/>) and full Authenticode / path / session enforcement, done in
/// <see cref="ClientIdentityVerifier"/> and invoked from <see cref="ConnectionHandler"/> right
/// after the lookup below succeeds — this class remains a pure lookup table.
/// </summary>
public sealed class ClientRegistry
{
    private readonly Dictionary<string, ClientRegistration> _byId;

    private ClientRegistry(IEnumerable<ClientRegistration> clients)
        => _byId = clients.ToDictionary(c => c.ClientId, StringComparer.OrdinalIgnoreCase);

    public int Count => _byId.Count;

    public ClientRegistration? Find(string clientId)
        => _byId.TryGetValue(clientId, out var client) ? client : null;

    /// <summary>Phase 3: build the registry from a loaded <see cref="PebConfig"/>.</summary>
    public static ClientRegistry Load(PebConfig config)
        => new(config.Clients);

    /// <summary>
    /// Phase 1/2 fallback: returns an in-memory registry with only the hard-coded demo client.
    /// Retained for unit tests and emergency recovery. Prefer <see cref="Load"/> in production.
    /// </summary>
    public static ClientRegistry LoadOrDefault()
    {
        var demo = new ClientRegistration
        {
            ClientId = "demo-client",
            FriendlyName = "PEB Demo Client",
            ExecutablePath = "*",
            Publisher = "HAL9000",
            SigningCertThumbprint = "DEV",
            Capabilities = new[]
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

        return new ClientRegistry(new[] { demo });
    }
}
