using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Tests;

/// <summary>
/// In-memory <see cref="IAuditSink"/> for pipeline/dispatch tests: records every call so tests
/// can assert what got audited (and in what order) without touching disk or the Event Log.
/// </summary>
internal sealed class InMemoryAuditSink : IAuditSink
{
    internal sealed record Entry(AuditEventType EventType, Guid RequestId, string Note, string? CommandHash);

    public List<Entry> Entries { get; } = [];

    public string Write(AuditEventType eventType, ExecRequest request, ClientRegistration client, string note, string? commandHash = null, int? clientSessionId = null, string? clientUserSid = null)
    {
        Entries.Add(new Entry(eventType, request.RequestId, note, commandHash));
        return Guid.NewGuid().ToString("N");
    }

    public string WriteExecution(AuditEventType eventType, ApprovedRequest approved, ExecRequest request, ClientRegistration client, string note, int? clientSessionId = null, string? clientUserSid = null)
    {
        Entries.Add(new Entry(eventType, approved.RequestId, note, approved.DescriptorHash));
        return Guid.NewGuid().ToString("N");
    }

    public string WriteExecutionCompleted(ApprovedRequest approved, ExecRequest request, ClientRegistration client, ExecutionResult result, string stdout, string stderr, bool outputTruncated, int? clientSessionId = null, string? clientUserSid = null)
    {
        Entries.Add(new Entry(AuditEventType.ExecutionCompleted, approved.RequestId, "completed", approved.DescriptorHash));
        return Guid.NewGuid().ToString("N");
    }
}
