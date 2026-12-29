namespace Hal9000.Peb.Contracts;

/// <summary>
/// Protocol-level constants shared by every PEB component and client.
/// </summary>
public static class PebProtocol
{
    /// <summary>Current wire/contract protocol version.</summary>
    public const int Version = 1;

    /// <summary>Client-facing named pipe (resolves to \\.\pipe\HAL9000.PEB).</summary>
    public const string ClientPipeName = "HAL9000.PEB";

    /// <summary>Private Core &lt;-&gt; Helper control pipe. Never exposed to AI clients.</summary>
    public const string ControlPipeName = "HAL9000.PEB.Control";

    /// <summary>
    /// Phase 6: administrator-only diagnostics pipe (<c>hal9000-peb status</c>/<c>--status</c>).
    /// ACLed to Administrators + LocalSystem only — never exposed to AI clients, and carries no
    /// execution capability whatsoever, only read-only status queries. See <c>AdminPipeAcl</c>.
    /// </summary>
    public const string AdminPipeName = "HAL9000.PEB.Admin";

    /// <summary>Windows Event Log source name (secondary audit sink).</summary>
    public const string EventLogSource = "HAL9000 PEB";

    /// <summary>ETW provider name (review #4 — tertiary audit sink).</summary>
    public const string EtwProviderName = "HAL9000-PEB";

    /// <summary>
    /// Windows Service name for PEB Core, installed under the virtual account
    /// <c>NT SERVICE\HAL9000PEB.Core</c> (design §6.1). Shared between the installer (which
    /// creates the service) and the Helper (which ACLs the control pipe to that account's SID) so
    /// the two never drift out of sync.
    /// </summary>
    public const string CoreServiceName = "HAL9000PEB.Core";

    /// <summary>Windows Service name for the Session/Token Helper, installed under LocalSystem.</summary>
    public const string HelperServiceName = "HAL9000PEB.Helper";
}
