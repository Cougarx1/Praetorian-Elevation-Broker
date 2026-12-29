using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Contracts.Audit;

/// <summary>
/// Contract for all audit sinks (review #7). Three sinks implement this interface:
/// <see cref="JsonlAuditSink"/> (hash-chained JSONL, primary/canonical),
/// <see cref="EventLogAuditSink"/> (Windows Event Log, SIEM-friendly), and
/// <see cref="EtwAuditSink"/> (ETW, WPA/PerfView diagnostics).
/// <para>
/// Callers depend on <see cref="IAuditSink"/> exclusively; concrete types are composed in
/// <c>Program.cs</c> and routed through <see cref="MultiAuditSink"/>.
/// </para>
/// <para>
/// All three overloads return a canonical <c>AuditId</c> string. When multiple sinks are active,
/// only the <em>primary</em> (JSONL) sink's return value is the canonical ID; secondary sinks
/// may return <see cref="string.Empty"/> and use the shared <c>RequestId</c> as the correlation key.
/// </para>
/// </summary>
public interface IAuditSink
{
    /// <summary>
    /// Write a request-level event: <c>Request</c>, <c>Preview</c>, or <c>Denied</c> (pre-approval).
    /// </summary>
    /// <returns>The canonical audit ID for the persisted entry.</returns>
    /// <remarks>
    /// Phase 6: <paramref name="clientSessionId"/>/<paramref name="clientUserSid"/> are optional
    /// correlation fields (design: "trace the request across Core, Helper, Approval UI, Client
    /// SDK"). Defaulted so every pre-Phase-6 call site keeps compiling unchanged; callers that
    /// know the connecting client's session/identity (<c>ConnectionHandler</c>, via
    /// <c>ClientIdentityVerifier.Result</c>) pass them through.
    /// </remarks>
    string Write(
        AuditEventType     eventType,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        string?            commandHash = null,
        int?               clientSessionId = null,
        string?            clientUserSid = null);

    /// <summary>
    /// Write an execution-path event: <c>Approved</c>, <c>Error</c>, or
    /// <c>Denied</c> at dispatch (post-approval).
    /// </summary>
    /// <returns>The canonical audit ID for the persisted entry.</returns>
    /// <remarks>Phase 6: <paramref name="clientSessionId"/>/<paramref name="clientUserSid"/> —
    /// see <see cref="Write"/>. <c>approved.ApprovalId</c> is always recorded automatically.</remarks>
    string WriteExecution(
        AuditEventType     eventType,
        ApprovedRequest    approved,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        int?               clientSessionId = null,
        string?            clientUserSid = null);

    /// <summary>
    /// Write an <c>ExecutionCompleted</c> event with the full output transcript.
    /// </summary>
    /// <returns>The canonical audit ID for the persisted entry.</returns>
    string WriteExecutionCompleted(
        ApprovedRequest    approved,
        ExecRequest        request,
        ClientRegistration client,
        ExecutionResult    result,
        string             stdout,
        string             stderr,
        bool               outputTruncated,
        int?               clientSessionId = null,
        string?            clientUserSid = null);
}
