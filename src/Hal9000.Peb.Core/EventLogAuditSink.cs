using System.Diagnostics;
using System.Security;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 Windows Event Log audit sink. Writes a summary entry per audit event alongside
/// the JSONL primary store, making audit data visible in Event Viewer and ingestible by SIEMs
/// without reading the JSONL file.
/// <para>
/// Source registration (<c>"HAL9000PEB"</c> in the Application log) requires admin rights.
/// If the source is not registered (Phase 4 installer handles this), falls back to writing
/// under the built-in <c>"Application"</c> source, which is always available.
/// </para>
/// <para>
/// Returns <see cref="string.Empty"/> for all <c>auditId</c> return values; the canonical ID
/// lives in <see cref="JsonlAuditSink"/>. Use <c>RequestId</c> to correlate across sinks.
/// </para>
/// </summary>
public sealed class EventLogAuditSink : IAuditSink
{
    private static readonly string Source = EnsureSource();

    // Stable event IDs — never reorder or reuse.
    private const int EvtRequest            = 1000;
    private const int EvtPreview            = 1001;
    private const int EvtApproved           = 1002;
    private const int EvtDenied             = 1003;
    private const int EvtExecutionCompleted = 1004;
    private const int EvtError              = 1005;

    // ── Source registration ───────────────────────────────────────────────────

    private static string EnsureSource()
    {
        // Phase 6 fix: this MUST match PebProtocol.EventLogSource — the installer's
        // ProgramDataProvisioner.RegisterEventLogSource() registers exactly that name at install
        // time. Previously this used its own hardcoded "HAL9000PEB" (no space) literal, which
        // never matched the installer's "HAL9000 PEB" (with space), so production installs always
        // silently fell through to the "Application" fallback below even though the installer
        // believed it had successfully registered a dedicated source. Caught while wiring Phase 6
        // diagnostics (`--status`), which needed one authoritative source name to check against.
        string preferred = PebProtocol.EventLogSource;
        try
        {
            if (!EventLog.SourceExists(preferred))
                EventLog.CreateEventSource(preferred, "Application");
            return preferred;
        }
        catch (SecurityException)
        {
            // Not running elevated — Phase 4 installer registers the source.
            return "Application";
        }
        catch (Exception)
        {
            return "Application";
        }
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
        int evtId = eventType switch
        {
            AuditEventType.Preview => EvtPreview,
            AuditEventType.Denied  => EvtDenied,
            _                      => EvtRequest
        };

        WriteEntry(evtId, EventLogEntryType.Information,
            $"PEB {eventType}: client={client.ClientId} req={request.RequestId} " +
            $"exe={request.Executable} hash={commandHash ?? "-"} note={note} " +
            $"sessionId={clientSessionId?.ToString() ?? "-"} sid={clientUserSid ?? "-"}");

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
        var (evtId, evtType) = eventType switch
        {
            AuditEventType.Approved => (EvtApproved, EventLogEntryType.Information),
            AuditEventType.Denied   => (EvtDenied,   EventLogEntryType.Warning),
            AuditEventType.Error    => (EvtError,     EventLogEntryType.Error),
            _                       => (EvtRequest,   EventLogEntryType.Information)
        };

        WriteEntry(evtId, evtType,
            $"PEB {eventType}: client={client.ClientId} req={approved.RequestId} " +
            $"approvalId={approved.ApprovalId:D} exe={request.Executable} approver={approved.Approver ?? "-"} " +
            $"hash={approved.DescriptorHash} note={note} " +
            $"sessionId={clientSessionId?.ToString() ?? "-"} sid={clientUserSid ?? "-"}");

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
        EventLogEntryType evtType =
            result.ExitCode == 0 ? EventLogEntryType.Information : EventLogEntryType.Warning;

        WriteEntry(EvtExecutionCompleted, evtType,
            $"PEB ExecutionCompleted: client={client.ClientId} req={approved.RequestId} " +
            $"approvalId={approved.ApprovalId:D} exe={request.Executable} exit={result.ExitCode} " +
            $"duration={result.Duration.TotalMilliseconds:F0}ms truncated={outputTruncated} " +
            $"hash={approved.DescriptorHash} " +
            $"sessionId={clientSessionId?.ToString() ?? "-"} sid={clientUserSid ?? "-"}");

        return string.Empty;
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static void WriteEntry(int eventId, EventLogEntryType type, string message)
    {
        try
        {
            EventLog.WriteEntry(Source, message, type, eventId);
        }
        catch (Exception ex)
        {
            // Event Log failures must not crash the broker; log to stderr and continue.
            Console.Error.WriteLine(
                $"[EventLogAuditSink] Failed to write event {eventId}: {ex.Message}");
        }
    }
}
