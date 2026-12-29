using System.Text.Json.Serialization;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Contracts.Admin;

/// <summary>
/// Phase 6: the diagnostics protocol carried over the administrator-only admin pipe
/// (<see cref="PebProtocol.AdminPipeName"/>). Deliberately separate from both the client-facing
/// wire protocol (<see cref="Wire.PebMessage"/>) and the Core&lt;-&gt;Helper control protocol
/// (<see cref="Control.ControlMessage"/>) — this hierarchy carries no execution capability at all,
/// only read-only status. A compromised or careless change here can leak operational details, but
/// can never itself cause a privileged action.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(StatusRequest),  "StatusRequest")]
[JsonDerivedType(typeof(StatusResponse), "StatusResponse")]
public abstract record AdminMessage
{
    public int Schema { get; init; } = PebProtocol.Version;
}

/// <summary>CLI (<c>--status</c>) -&gt; Core: "what is your live state right now?"</summary>
public sealed record StatusRequest : AdminMessage
{
    public required Guid RequestId { get; init; }
}

/// <summary>
/// Core -&gt; CLI: a snapshot of live, in-process state that only the running Core instance can
/// answer authoritatively — approval queue depth, negotiated session availability, and how long
/// it has been up. Everything else the <c>--status</c> command reports (service state, signing
/// certificates, Event Log source, config file validity) is gathered independently by the CLI
/// itself, out of process, and does not need this round trip.
/// </summary>
public sealed record StatusResponse : AdminMessage
{
    public required Guid RequestId { get; init; }
    public required int ProcessId { get; init; }
    public required DateTimeOffset StartedAtUtc { get; init; }
    public required string CoreVersion { get; init; }
    public required string SessionInfoProviderKind { get; init; }
    public required InteractiveSessionInfo SessionInfo { get; init; }
    public required int ApprovalQueueLength { get; init; }
    public required bool RateLimitEnabled { get; init; }
    public required bool HelperReachable { get; init; }
}
