using System.Text.Json.Serialization;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Contracts.Wire;

/// <summary>
/// Base type for all client-facing messages. Polymorphic on the "type" discriminator.
/// Connection sequence (review #8): Hello -&gt; HelloAck (capability negotiation) -&gt; ExecRequest(s).
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type")]
[JsonDerivedType(typeof(HelloRequest), "Hello")]
[JsonDerivedType(typeof(HelloResponse), "HelloAck")]
[JsonDerivedType(typeof(ExecRequest), "ExecRequest")]
[JsonDerivedType(typeof(PreviewResponse), "Preview")]
[JsonDerivedType(typeof(OutputMessage), "Output")]
[JsonDerivedType(typeof(QueuedMessage), "Queued")]
[JsonDerivedType(typeof(ResultMessage), "Result")]
[JsonDerivedType(typeof(DeniedMessage), "Denied")]
public abstract record PebMessage
{
    public int Schema { get; init; } = PebProtocol.Version;
}

/// <summary>Client -&gt; broker. Opens capability negotiation before any execution request.</summary>
public sealed record HelloRequest : PebMessage
{
    public required string ClientId { get; init; }
    public required string ClientVersion { get; init; }
    public required int MaxProtocolVersion { get; init; }
    public required IReadOnlyList<string> RequestedCapabilities { get; init; }
}

/// <summary>Broker -&gt; client. The negotiated feature set for this connection.</summary>
public sealed record HelloResponse : PebMessage
{
    public required int NegotiatedProtocolVersion { get; init; }
    public required IReadOnlyList<string> GrantedCapabilities { get; init; }

    /// <summary>Opaque per-connection token the client echoes on subsequent requests.</summary>
    public required string SessionToken { get; init; }
}

/// <summary>Client -&gt; broker. A request to execute (or preview) a privileged command.</summary>
public sealed record ExecRequest : PebMessage
{
    public required Guid RequestId { get; init; }
    public required string ClientId { get; init; }
    public required RunnerKind Runner { get; init; }
    public required string Executable { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public required string WorkingDirectory { get; init; }

    /// <summary>Defaults to the user's linked-elevated token (review #1).</summary>
    public TokenMode TokenMode { get; init; } = TokenMode.UserElevated;

    public int TimeoutSeconds { get; init; } = 120;

    /// <summary>Mandatory justification (review #4).</summary>
    public required string Reason { get; init; }

    /// <summary>If true, the pipeline returns what WOULD run and performs no privileged action (review #6).</summary>
    public bool Preview { get; init; }

    /// <summary>Project the request onto the immutable descriptor used for hashing/approval.</summary>
    public CommandDescriptor ToDescriptor() => new()
    {
        Runner = Runner,
        Executable = Executable,
        Arguments = Arguments,
        WorkingDirectory = WorkingDirectory,
        TokenMode = TokenMode,
        Reason = Reason
    };
}

/// <summary>Broker -&gt; client. Result of a preview; no execution occurred.</summary>
public sealed record PreviewResponse : PebMessage
{
    public required Guid RequestId { get; init; }
    public required string WouldExecute { get; init; }
    public required string CommandHash { get; init; }
    public required string AuditId { get; init; }
}

/// <summary>Broker -&gt; client. A live chunk of process output (base64-encoded bytes).</summary>
public sealed record OutputMessage : PebMessage
{
    public required Guid RequestId { get; init; }
    public required OutputStream Stream { get; init; }
    public required long Seq { get; init; }
    public required string Data { get; init; }
}

/// <summary>
/// Broker -&gt; client. Phase 6: sent once, non-terminally, when a request cannot proceed to the
/// approval UI immediately because no interactive, unlocked, display-capable session is currently
/// available (design instruction: "no silent approval, no immediate failure just because the
/// screen is locked"). The broker keeps retrying in the background; the client should keep reading
/// — a <see cref="ResultMessage"/> or <see cref="DeniedMessage"/> still follows once the request
/// either proceeds to a human decision or the queue wait is exhausted
/// (<see cref="DenialReason.SessionUnavailable"/>).
/// </summary>
public sealed record QueuedMessage : PebMessage
{
    public required Guid RequestId { get; init; }
    public required InteractiveSessionAvailability Availability { get; init; }
    public required string Reason { get; init; }
    public required DateTimeOffset QueuedAtUtc { get; init; }
}

/// <summary>Broker -&gt; client. Terminal result of an approved execution.</summary>
public sealed record ResultMessage : PebMessage
{
    public required Guid RequestId { get; init; }
    public required bool Approved { get; init; }
    public required string CommandHash { get; init; }
    public DateTimeOffset? ApprovedAtUtc { get; init; }
    public DateTimeOffset? ExecutedAtUtc { get; init; }
    public int ExitCode { get; init; }
    public long DurationMs { get; init; }
    public bool Truncated { get; init; }
    public required string AuditId { get; init; }
}

/// <summary>Why a request did not execute.</summary>
public enum DenialReason
{
    UserDenied,
    AuthFailed,
    HashMismatch,
    SignatureInvalid,
    MissingReason,
    NotNegotiated,
    RateLimited,
    /// <summary>Phase 6: the request was queued waiting for a display-capable interactive session,
    /// but none became available within the configured maximum queue wait. Distinct from
    /// <see cref="UserDenied"/> — no human ever saw this request.</summary>
    SessionUnavailable,
    Error
}

/// <summary>Broker -&gt; client. The request was denied or failed before/at execution.</summary>
public sealed record DeniedMessage : PebMessage
{
    public required Guid RequestId { get; init; }
    public required DenialReason Reason { get; init; }
    public string? Detail { get; init; }
}
