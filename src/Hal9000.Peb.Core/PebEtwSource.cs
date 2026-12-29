using System.Diagnostics.Tracing;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 ETW provider for HAL9000 PEB (review #4).
/// <para>
/// Event source name: <c>"HAL9000-PEB"</c>. Subscribe with:
/// <code>
///   logman start PebTrace -p "HAL9000-PEB" -o peb.etl -ets
///   logman stop  PebTrace -ets
/// </code>
/// Or use PerfView / WPA. All methods guard on <see cref="EventSource.IsEnabled()"/> before
/// doing any string work so the overhead when no subscriber is active is negligible.
/// </para>
/// </summary>
[EventSource(Name = "HAL9000-PEB")]
internal sealed class PebEtwSource : EventSource
{
    /// <summary>Singleton access point. ETW providers must be singletons per process.</summary>
    public static readonly PebEtwSource Log = new();

    // Event IDs are stable — never reorder or reuse.
    private const int IdRequestReceived      = 1;
    private const int IdPreview              = 2;
    private const int IdApproved             = 3;
    private const int IdDenied               = 4;
    private const int IdExecutionCompleted   = 5;
    private const int IdExecutionError       = 6;

    [Event(IdRequestReceived, Level = EventLevel.Informational,
        Message = "Request received: requestId={0} clientId={1}")]
    public void RequestReceived(string requestId, string clientId)
    {
        if (IsEnabled()) WriteEvent(IdRequestReceived, requestId, clientId);
    }

    [Event(IdPreview, Level = EventLevel.Informational,
        Message = "Preview: requestId={0} clientId={1}")]
    public void Preview(string requestId, string clientId)
    {
        if (IsEnabled()) WriteEvent(IdPreview, requestId, clientId);
    }

    [Event(IdApproved, Level = EventLevel.Informational,
        Message = "Approved: requestId={0} approver={1}")]
    public void Approved(string requestId, string approver)
    {
        if (IsEnabled()) WriteEvent(IdApproved, requestId, approver);
    }

    [Event(IdDenied, Level = EventLevel.Warning,
        Message = "Denied: requestId={0} reason={1}")]
    public void Denied(string requestId, string reason)
    {
        if (IsEnabled()) WriteEvent(IdDenied, requestId, reason);
    }

    [Event(IdExecutionCompleted, Level = EventLevel.Informational,
        Message = "ExecutionCompleted: requestId={0} exitCode={1} durationMs={2}")]
    public void ExecutionCompleted(string requestId, int exitCode, long durationMs)
    {
        if (IsEnabled()) WriteEvent(IdExecutionCompleted, requestId, exitCode, durationMs);
    }

    [Event(IdExecutionError, Level = EventLevel.Error,
        Message = "ExecutionError: requestId={0} message={1}")]
    public void ExecutionError(string requestId, string message)
    {
        if (IsEnabled()) WriteEvent(IdExecutionError, requestId, message);
    }
}
