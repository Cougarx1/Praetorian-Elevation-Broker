using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// Fans audit events out to an ordered array of <see cref="IAuditSink"/> implementations.
/// <para>
/// The <em>first</em> sink in the array is the primary (canonical) sink. Its return value
/// (the <c>AuditId</c>) is propagated to callers. All subsequent sinks are called in order
/// and their return values are discarded. Any sink that throws is caught and logged to stderr
/// so a malfunctioning secondary sink (e.g. a full Event Log) cannot block the audit pipeline.
/// </para>
/// <para>
/// Instantiate with the JSONL sink as element 0, then EventLog, then ETW — this order ensures
/// that even if a secondary sink fails, the forensic JSONL record is already written.
/// </para>
/// </summary>
public sealed class MultiAuditSink : IAuditSink
{
    private readonly IAuditSink[] _sinks;

    public MultiAuditSink(params IAuditSink[] sinks)
    {
        if (sinks.Length == 0)
            throw new ArgumentException("At least one sink is required.", nameof(sinks));
        _sinks = sinks;
    }

    // ── IAuditSink ────────────────────────────────────────────────────────────

    public string Write(
        AuditEventType     eventType,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        string?            commandHash = null,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        string auditId = _sinks[0].Write(eventType, request, client, note, commandHash, clientSessionId, clientUserSid);
        FanOut(i => _sinks[i].Write(eventType, request, client, note, commandHash, clientSessionId, clientUserSid));
        return auditId;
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
        string auditId = _sinks[0].WriteExecution(eventType, approved, request, client, note, clientSessionId, clientUserSid);
        FanOut(i => _sinks[i].WriteExecution(eventType, approved, request, client, note, clientSessionId, clientUserSid));
        return auditId;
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
        string auditId = _sinks[0].WriteExecutionCompleted(
            approved, request, client, result, stdout, stderr, outputTruncated, clientSessionId, clientUserSid);

        FanOut(i => _sinks[i].WriteExecutionCompleted(
            approved, request, client, result, stdout, stderr, outputTruncated, clientSessionId, clientUserSid));

        return auditId;
    }

    // ── Private: call sinks[1..n], swallow per-sink failures ─────────────────

    private void FanOut(Action<int> call)
    {
        for (int i = 1; i < _sinks.Length; i++)
        {
            try
            {
                call(i);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    $"[MultiAuditSink] Sink {_sinks[i].GetType().Name} threw: {ex.Message}");
            }
        }
    }
}
