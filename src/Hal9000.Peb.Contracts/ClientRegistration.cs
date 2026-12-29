namespace Hal9000.Peb.Contracts;

/// <summary>
/// A registered AI client (review #9). Replaces the flat path/signature allow-list with rich,
/// auditable metadata. The registry is stored under a write-restricted path so a medium-integrity
/// process (including an AI client) cannot register or modify itself.
/// </summary>
public sealed record ClientRegistration
{
    public required string ClientId { get; init; }
    public required string FriendlyName { get; init; }
    public required string ExecutablePath { get; init; }
    public required string Publisher { get; init; }

    /// <summary>Windows SID permitted to use this registration. Production configurations must
    /// bind every client to an explicit interactive owner identity.</summary>
    public string? AllowedUserSid { get; init; }

    /// <summary>Authenticode signing certificate thumbprint the client image must match.</summary>
    public required string SigningCertThumbprint { get; init; }

    /// <summary>Capabilities this client is permitted to negotiate (see <see cref="PebCapabilities"/>).</summary>
    public required IReadOnlyList<string> Capabilities { get; init; }

    /// <summary>Minimum acceptable client version (semantic version string).</summary>
    public required string MinVersion { get; init; }

    public bool Enabled { get; init; } = true;
}
