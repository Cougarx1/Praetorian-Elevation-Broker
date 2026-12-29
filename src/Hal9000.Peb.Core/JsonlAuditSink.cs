using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 primary audit sink: a hash-chained JSONL file plus console echo. Implements
/// <see cref="IAuditSink"/> and is the canonical source of audit IDs.
/// <para>
/// The chain (<c>EntryHash = SHA256(prevHash + entryJson)</c>) is tamper-evident:
/// modifying any entry breaks all subsequent link hashes. Verify with <see cref="AuditExporter"/>.
/// </para>
/// <para>
/// Sensitive fields (<c>Arguments</c>, <c>Stdout</c>, <c>Stderr</c>) are passed through
/// <see cref="ISecretRedactor"/> before persistence (review #9).
/// </para>
/// <para>
/// Phase 4: the Phase 2-era <c>ConsoleAuditSink</c> compat shim has been removed; every
/// caller now depends on <see cref="IAuditSink"/> directly, so this class is <see langword="sealed"/>.
/// </para>
/// </summary>
public sealed class JsonlAuditSink : IAuditSink
{
    private readonly object           _gate     = new();
    private readonly string           _path;
    private readonly ISecretRedactor  _redactor;
    private          string           _previousHash = new string('0', 64);
    private          long             _expectedLength;
    private          bool             _needsNewline;

    /// <summary>Convenience path: <c>AppContext.BaseDirectory\audit.jsonl</c>.</summary>
    public static string DefaultPath =>
        Path.Combine(AppContext.BaseDirectory, "audit.jsonl");

    public JsonlAuditSink(ISecretRedactor redactor, string auditFilePath)
    {
        _redactor = redactor;
        _path     = auditFilePath;

        // Ensure the directory exists so File.AppendAllText never fails with DirectoryNotFound.
        string? dir = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        // Resume only a verified chain. Never reset the link on service restart or
        // silently repair existing records. Exclude other writers while inspecting it.
        using var stream = new FileStream(_path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
        var report = AuditExporter.VerifyStream(stream);
        if (!report.IsIntact)
            throw new InvalidDataException("AUDIT_CHAIN_INVALID: preserve the existing audit; explicit owner-authorized recovery is required.");
        _previousHash = report.LastEntryHash;
        _expectedLength = stream.Length;
        if (stream.Length > 0)
        {
            stream.Position = stream.Length - 1;
            _needsNewline = stream.ReadByte() != '\n';
        }
    }

    // ── IAuditSink: request-level events ─────────────────────────────────────

    public string Write(
        AuditEventType     eventType,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        string?            commandHash = null,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        lock (_gate)
        {
            var entry = new AuditEntry
            {
                AuditId           = Guid.NewGuid().ToString("N"),
                EventType         = eventType,
                RequestId         = request.RequestId,
                TimestampUtc      = DateTimeOffset.UtcNow,
                User              = Environment.UserName,
                Computer          = Environment.MachineName,
                ClientId          = client.ClientId,
                ClientName        = client.FriendlyName,
                Executable        = request.Executable,
                Arguments         = _redactor.RedactArguments(request.Arguments),
                WorkingDirectory  = request.WorkingDirectory,
                TokenMode         = request.TokenMode.ToString(),
                CommandHash       = commandHash,
                Reason            = request.Reason,
                ClientSessionId   = clientSessionId,
                ClientUserSid     = clientUserSid,
                PreviousEntryHash = _previousHash
            };

            return Persist(entry,
                $"[audit:{eventType}] {note} req={request.RequestId} hash={commandHash ?? "-"}");
        }
    }

    // ── IAuditSink: execution-path events ────────────────────────────────────

    public string WriteExecution(
        AuditEventType     eventType,
        ApprovedRequest    approved,
        ExecRequest        request,
        ClientRegistration client,
        string             note,
        int?               clientSessionId = null,
        string?            clientUserSid = null)
    {
        lock (_gate)
        {
            var entry = new AuditEntry
            {
                AuditId           = Guid.NewGuid().ToString("N"),
                EventType         = eventType,
                RequestId         = approved.RequestId,
                TimestampUtc      = DateTimeOffset.UtcNow,
                User              = Environment.UserName,
                Computer          = Environment.MachineName,
                ClientId          = client.ClientId,
                ClientName        = client.FriendlyName,
                Executable        = request.Executable,
                Arguments         = _redactor.RedactArguments(request.Arguments),
                WorkingDirectory  = request.WorkingDirectory,
                TokenMode         = request.TokenMode.ToString(),
                CommandHash       = approved.DescriptorHash,
                Reason            = request.Reason,
                ApprovalResult    = eventType == AuditEventType.Approved ? "approved" : note,
                Approver          = approved.Approver,
                ApprovedAtUtc     = approved.ApprovedAtUtc,
                Signature         = approved.Signature,
                SigningKeyId      = approved.SigningKeyId,
                Nonce             = approved.Nonce,
                ApprovalId        = approved.ApprovalId,
                ClientSessionId   = clientSessionId,
                ClientUserSid     = clientUserSid,
                PreviousEntryHash = _previousHash
            };

            return Persist(entry,
                $"[audit:{eventType}] {note} req={approved.RequestId} hash={approved.DescriptorHash}");
        }
    }

    // ── IAuditSink: execution completed with transcript ───────────────────────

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
        lock (_gate)
        {
            var entry = new AuditEntry
            {
                AuditId           = Guid.NewGuid().ToString("N"),
                EventType         = AuditEventType.ExecutionCompleted,
                RequestId         = approved.RequestId,
                TimestampUtc      = DateTimeOffset.UtcNow,
                User              = Environment.UserName,
                Computer          = Environment.MachineName,
                ClientId          = client.ClientId,
                ClientName        = client.FriendlyName,
                Executable        = request.Executable,
                Arguments         = _redactor.RedactArguments(request.Arguments),
                WorkingDirectory  = request.WorkingDirectory,
                TokenMode         = request.TokenMode.ToString(),
                CommandHash       = approved.DescriptorHash,
                Reason            = request.Reason,
                ApprovalResult    = "approved",
                Approver          = approved.Approver,
                ApprovedAtUtc     = approved.ApprovedAtUtc,
                Signature         = approved.Signature,
                SigningKeyId      = approved.SigningKeyId,
                Nonce             = approved.Nonce,
                ApprovalId        = approved.ApprovalId,
                ClientSessionId   = clientSessionId,
                ClientUserSid     = clientUserSid,
                ExecutedAtUtc     = result.StartedAtUtc,
                CompletedAtUtc    = result.CompletedAtUtc,
                ExitCode          = result.ExitCode,
                DurationMs        = (long)result.Duration.TotalMilliseconds,
                Stdout            = _redactor.RedactText(stdout),
                Stderr            = _redactor.RedactText(stderr),
                OutputTruncated   = outputTruncated,
                PreviousEntryHash = _previousHash
            };

            return Persist(entry,
                $"[audit:ExecutionCompleted] req={approved.RequestId} exit={result.ExitCode} " +
                $"duration={result.Duration.TotalMilliseconds:F0}ms hash={approved.DescriptorHash}");
        }
    }

    // ── Private: chain, serialise, and persist one entry ─────────────────────

    /// <summary>
    /// Must be called under <see cref="_gate"/>.
    /// Computes <c>EntryHash = SHA256(prevHash + bodyJson)</c>, appends the entry to the JSONL
    /// file, updates <see cref="_previousHash"/>, and echoes a summary to the console.
    /// </summary>
    private string Persist(AuditEntry entry, string consoleLine)
    {
        // Serialise WITHOUT EntryHash so the hash covers only the body.
        string bodyJson   = JsonSerializer.Serialize(entry, PebJson.Options);
        string entryHash  = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(_previousHash + bodyJson)));

        // Stamp the entry with its hash and write the final form.
        entry = entry with { EntryHash = entryHash };
        // One writer at a time, and reject a stale instance or externally changed file.
        // Open, not OpenOrCreate: deletion must not silently start a replacement chain.
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        if (stream.Length != _expectedLength)
            throw new InvalidDataException("AUDIT_FILE_CHANGED: audit length changed outside this writer.");
        stream.Position = stream.Length;
        byte[] bytes = Encoding.UTF8.GetBytes((_needsNewline ? Environment.NewLine : string.Empty) +
            JsonSerializer.Serialize(entry, PebJson.Options) + Environment.NewLine);
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
        _expectedLength = stream.Length;
        _needsNewline = false;
        _previousHash = entryHash;

        Console.WriteLine($"{consoleLine} audit={entry.AuditId}");
        return entry.AuditId;
    }
}
