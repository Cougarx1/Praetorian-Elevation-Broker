using System.Text.Json.Serialization;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Contracts.Control;

/// <summary>
/// Private Core &lt;-&gt; Helper control protocol. The Helper is privileged infrastructure, not
/// application logic (review #12): it performs ONLY token acquisition, approval-UI launch, and
/// approved-process launch. It contains no client auth, policy, config, or business logic, and it
/// does not parse client-facing data. Commands below carry only the OS-level primitives the Helper
/// needs, each bound to a one-time nonce issued by the Core.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(Heartbeat),                  "Heartbeat")]
[JsonDerivedType(typeof(LaunchApprovalUiCommand),    "LaunchApprovalUi")]
[JsonDerivedType(typeof(LaunchProcessCommand),       "LaunchProcess")]
[JsonDerivedType(typeof(ResolveClientImageCommand),  "ResolveClientImage")]
[JsonDerivedType(typeof(GetInteractiveSessionInfoCommand), "GetInteractiveSessionInfo")]
[JsonDerivedType(typeof(HelperOutputChunk),          "HelperOutputChunk")]
[JsonDerivedType(typeof(HelperResult),               "HelperResult")]
public abstract record ControlMessage
{
    public int Schema { get; init; } = PebProtocol.Version;
}

/// <summary>Mutual liveness signal (review #6). Either side detects silence and lets Windows
/// Service Recovery restart the faulted component.</summary>
public sealed record Heartbeat : ControlMessage
{
    public required string Source { get; init; }   // "core" | "helper"
    public required DateTimeOffset SentAtUtc { get; init; }
    public required long Sequence { get; init; }
}

/// <summary>Core -&gt; Helper: project the approval dialog into the interactive session.
/// <see cref="DescriptorPayload"/> is opaque to the Helper — it is handed to the UI process
/// unmodified and unparsed.</summary>
public sealed record LaunchApprovalUiCommand : ControlMessage
{
    public required Guid RequestId { get; init; }
    public required string Nonce { get; init; }
    public required string DescriptorPayload { get; init; }
    public required bool SecureDesktop { get; init; }
    /// <summary>The authenticated requester's interactive Windows session. The Helper must
    /// launch the UI into exactly this session and must never substitute another active session.</summary>
    public required int TargetSessionId { get; init; }
    /// <summary>SID resolved from the authenticated client connection. The Helper revalidates
    /// the session token against this SID immediately before displaying approval UI.</summary>
    public required string ExpectedUserSid { get; init; }

    /// <summary>Phase 6 correlation ID (design: "trace the request across Core, Helper, Approval
    /// UI, Client SDK"). Echoed verbatim in the Helper's and ApprovalUi's own log lines so a single
    /// value can be grepped across all three processes' output for one approval attempt.</summary>
    public Guid ApprovalId { get; init; }
}

/// <summary>
/// Core -&gt; Helper: resolve the image path of an arbitrary process ID (Phase 4, design §7.10).
/// Core runs under a deliberately least-privileged virtual service account and does not hold
/// SeDebugPrivilege, so it cannot open a process owned by a different logon session (the
/// interactive user's AI-client processes) even with PROCESS_QUERY_LIMITED_INFORMATION — Windows
/// checks the target's DACL regardless, and the default process DACL only grants the owner,
/// Administrators, and SYSTEM. The Helper (LocalSystem) already has this reach for its token
/// acquisition duties, so Core delegates the raw OS query here and keeps every policy decision —
/// whether the resulting path matches the Client Registry — to itself. This is a pure "what is
/// pid X" lookup: no client auth, no policy, no business logic in the Helper (review #12).
/// </summary>
public sealed record ResolveClientImageCommand : ControlMessage
{
    public required Guid RequestId { get; init; }
    public required uint ProcessId { get; init; }
}

/// <summary>
/// Core -&gt; Helper: report the current state of the interactive session (Phase 6, design §6.2
/// extension). The Helper — running as LocalSystem in Session 0 — is the only component that can
/// determine another session's lock state (via <c>WTSSessionInfoEx</c>); Core cannot do this for
/// itself the way it resolves client image paths, because there is no per-call OS primitive to
/// delegate here other than "ask the Helper to look." Pure read-only OS query: no policy, no
/// client data, no business logic (review #12 still holds — see <c>SessionInspector</c>).
/// </summary>
public sealed record GetInteractiveSessionInfoCommand : ControlMessage
{
    public required Guid RequestId { get; init; }
    /// <summary>Session selected from the authenticated named-pipe client, not ambient console
    /// state. This makes console and RDP routing deterministic and prevents session failover.</summary>
    public required int TargetSessionId { get; init; }
    public required string ExpectedUserSid { get; init; }
}

/// <summary>Core -&gt; Helper: launch an approved process under the requested token. The Core has
/// already authenticated, approved, signed, and verified the request; the Helper only performs the
/// OS launch with these primitives.</summary>
public sealed record LaunchProcessCommand : ControlMessage
{
    public required Guid RequestId { get; init; }
    public required string Nonce { get; init; }
    public required TokenMode TokenMode { get; init; }
    public required int TargetSessionId { get; init; }
    public required string ExpectedUserSid { get; init; }
    public required string Executable { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public required string WorkingDirectory { get; init; }
    public required int TimeoutSeconds { get; init; }
    /// <summary>Maximum bytes of combined stdout+stderr the Helper will forward. Default 16 MB.</summary>
    public long MaxOutputBytes { get; init; } = 16 * 1024 * 1024;

    /// <summary>Phase 6 correlation ID — see <see cref="LaunchApprovalUiCommand.ApprovalId"/>.</summary>
    public Guid ApprovalId { get; init; }
}

/// <summary>
/// Helper -&gt; Core: a chunk of stdout or stderr from a running process.
/// Intermediate messages stream before the terminal <see cref="HelperResult"/>.
/// </summary>
public sealed record HelperOutputChunk : ControlMessage
{
    public required Guid RequestId { get; init; }
    public required OutputStream Stream { get; init; }
    /// <summary>Raw bytes encoded as Base64.</summary>
    public required string DataBase64 { get; init; }
    /// <summary>Per-stream monotonic sequence number for ordering verification.</summary>
    public required long Seq { get; init; }
}

/// <summary>Helper -&gt; Core: terminal outcome of a control command.</summary>
public sealed record HelperResult : ControlMessage
{
    public required Guid RequestId { get; init; }
    public required bool Success { get; init; }
    public int? ProcessId { get; init; }
    public string? Error { get; init; }
    /// <summary>Set on <see cref="LaunchApprovalUiCommand"/> outcomes: the raw decision line from the UI subprocess (e.g. <c>APPROVED:{nonce}</c>).</summary>
    public string? Decision { get; init; }
    /// <summary>Set on <see cref="LaunchProcessCommand"/> outcomes.</summary>
    public int? ExitCode { get; init; }
    public long? DurationMs { get; init; }
    public bool? OutputTruncated { get; init; }
    /// <summary>Set on successful <see cref="ResolveClientImageCommand"/> outcomes.</summary>
    public string? ImagePath { get; init; }
    /// <summary>Set on <see cref="GetInteractiveSessionInfoCommand"/> outcomes.</summary>
    public InteractiveSessionInfo? SessionInfo { get; init; }
    /// <summary>Actual session and user SID observed from the token used for UI/process launch.
    /// Safe correlation values only; never contains credentials.</summary>
    public int? SessionId { get; init; }
    public string? UserSid { get; init; }
}
