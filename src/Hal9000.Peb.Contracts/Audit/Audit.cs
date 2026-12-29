namespace Hal9000.Peb.Contracts.Audit;

/// <summary>The lifecycle event an audit entry records.</summary>
public enum AuditEventType
{
    Request,
    Preview,
    Approved,
    Denied,
    ExecutionStarted,
    ExecutionCompleted,
    Error
}

/// <summary>
/// A forensic-quality audit record (review #7). Persisted to three sinks: hash-chained JSONL,
/// Windows Event Log, and ETW (review #4). Sensitive fields (<see cref="Arguments"/>,
/// <see cref="Stdout"/>, <see cref="Stderr"/>) are passed through <see cref="ISecretRedactor"/>
/// before persistence (review #9).
/// </summary>
public sealed record AuditEntry
{
    public required string AuditId { get; init; }
    public required AuditEventType EventType { get; init; }
    public required Guid RequestId { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required string User { get; init; }
    public required string Computer { get; init; }

    // ----- Requesting client (registered metadata) -----
    public string? ClientId { get; init; }
    public string? ClientName { get; init; }
    public string? ClientPath { get; init; }
    public string? ClientPublisher { get; init; }
    public string? ClientCertThumbprint { get; init; }
    public string? ClientVersion { get; init; }
    public int? ClientPid { get; init; }

    // ----- Phase 6 correlation IDs (trace one request across Core/Helper/ApprovalUi/Client) -----
    /// <summary>Identifies one approval artifact/attempt, distinct from <see cref="RequestId"/>
    /// (the original client request). Stamped on <c>ApprovedRequest.ApprovalId</c> and echoed in
    /// Helper/ApprovalUi log lines for the same attempt.</summary>
    public Guid? ApprovalId { get; init; }
    /// <summary>Windows session ID of the connecting client process, when known.</summary>
    public int? ClientSessionId { get; init; }
    /// <summary>SID (or account name, if SID translation failed) of the connecting client's
    /// Windows identity, when known.</summary>
    public string? ClientUserSid { get; init; }

    // ----- Command (redacted before persistence) -----
    public string? Executable { get; init; }
    public IReadOnlyList<string>? Arguments { get; init; }
    public string? WorkingDirectory { get; init; }
    public string? TokenMode { get; init; }
    public string? CommandHash { get; init; }
    public string? Reason { get; init; }

    // ----- Approval & signature (review #1) -----
    public string? ApprovalResult { get; init; }
    public string? Approver { get; init; }
    public DateTimeOffset? ApprovedAtUtc { get; init; }
    public string? Signature { get; init; }
    public string? SigningKeyId { get; init; }
    public string? Nonce { get; init; }

    // ----- Execution transcript -----
    public DateTimeOffset? ExecutedAtUtc { get; init; }
    public DateTimeOffset? CompletedAtUtc { get; init; }
    public int? ExitCode { get; init; }
    public long? DurationMs { get; init; }
    public string? TargetExecutableSha256 { get; init; }
    public string? Stdout { get; init; }
    public string? Stderr { get; init; }
    public bool OutputTruncated { get; init; }

    // ----- Tamper-evident hash chain -----
    public string? PreviousEntryHash { get; init; }
    public string? EntryHash { get; init; }

    public int SchemaVersion { get; init; } = PebProtocol.Version;
}

/// <summary>
/// Secret-aware auditing (review #9). Masks credentials in arguments and output before persistence
/// while preserving forensic structure (e.g. "--password ****" plus a hash of the original value).
/// v1 ships default rules; extensible for Azure / Graph / VMware / SQL parameter shapes.
/// </summary>
public interface ISecretRedactor
{
    IReadOnlyList<string> RedactArguments(IReadOnlyList<string> arguments);
    string RedactText(string text);
}
