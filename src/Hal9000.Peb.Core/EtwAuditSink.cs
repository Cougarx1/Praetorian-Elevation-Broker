using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 ETW audit sink. Adapts <see cref="IAuditSink"/> calls to typed
/// <see cref="PebEtwSource"/> events so WPA, PerfView, and logman subscribers receive
/// structured audit data without polling the JSONL file.
/// <para>
/// Returns <see cref="string.Empty"/> for all <c>auditId</c> return values because ETW does
/// not produce persistent IDs; the canonical audit ID lives in <see cref="JsonlAuditSink"/>.
/// <c>RequestId</c> is the universal correlation key across all three sinks.
/// </para>
/// </summary>
internal sealed class EtwAuditSink : IAuditSink
{
    public string Write(
        AuditEventType     eventType,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        string?            commandHash = null,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        // Phase 6: clientSessionId/clientUserSid are not yet part of the typed ETW event schema
        // (PebEtwSource) — RequestId remains the cross-sink correlation key here. Extending the
        // ETW payload is tracked as a documented gap, not silently dropped.
        switch (eventType)
        {
            case AuditEventType.Preview:
                PebEtwSource.Log.Preview(request.RequestId.ToString("D"), client.ClientId);
                break;
            case AuditEventType.Denied:
                PebEtwSource.Log.Denied(request.RequestId.ToString("D"), note);
                break;
            default:
                PebEtwSource.Log.RequestReceived(request.RequestId.ToString("D"), client.ClientId);
                break;
        }

        return string.Empty;
    }

    public string WriteExecution(
        AuditEventType     eventType,
        ApprovedRequest    approved,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        switch (eventType)
        {
            case AuditEventType.Approved:
                PebEtwSource.Log.Approved(
                    approved.RequestId.ToString("D"),
                    approved.Approver ?? "-");
                break;
            case AuditEventType.Denied:
            case AuditEventType.Error:
                PebEtwSource.Log.Denied(approved.RequestId.ToString("D"), note);
                break;
        }

        return string.Empty;
    }

    public string WriteExecutionCompleted(
        ApprovedRequest    approved,
        ExecRequest        request,
        ClientRegistration client,
        ExecutionResult    result,
        string             stdout,
        string             stderr,
        bool               outputTruncated,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        PebEtwSource.Log.ExecutionCompleted(
            approved.RequestId.ToString("D"),
            result.ExitCode,
            (long)result.Duration.TotalMilliseconds);

        return string.Empty;
    }
}
