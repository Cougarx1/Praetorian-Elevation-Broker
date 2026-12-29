using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 audit chain verifier (design §15 "export"). Reads <c>audit.jsonl</c> line by line,
/// re-derives each <c>EntryHash = SHA256(prevHash + bodyJson)</c>, and confirms it matches the
/// stored value. A mismatch means the entry was modified after the fact — or the chain was
/// interrupted by out-of-process file manipulation.
/// <para>
/// The body JSON used to compute the stored hash is the serialised <see cref="AuditEntry"/>
/// <em>before</em> the <c>EntryHash</c> field is set (i.e. <c>EntryHash = null</c>), which is
/// exactly how <see cref="JsonlAuditSink"/> writes it. <see cref="PebJson.Options"/> must be
/// used for both serialisation and verification to ensure identical key ordering and formatting.
/// </para>
/// <para>
/// Phase 5: package the verified entries + the report into a signed ZIP bundle for export to
/// an SOC or SIEM. For now, a human-readable report is sufficient.
/// </para>
/// </summary>
public static class AuditExporter
{
    /// <summary>
    /// Verify the hash chain of the audit file at <paramref name="jsonlPath"/>.
    /// </summary>
    /// <param name="jsonlPath">Absolute path to <c>audit.jsonl</c>.</param>
    /// <returns>A <see cref="AuditVerificationReport"/> describing chain integrity.</returns>
    public static AuditVerificationReport VerifyChain(string jsonlPath)
    {
        if (!File.Exists(jsonlPath))
        {
            return new AuditVerificationReport
            {
                TotalEntries = 0,
                BrokenLinks  = 1,
                IsIntact     = false,
                Issues       = [$"Audit file not found: {jsonlPath}"]
            };
        }

        using var stream = new FileStream(jsonlPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return VerifyStream(stream);
    }

    internal static AuditVerificationReport VerifyStream(Stream stream)
    {
        int          total    = 0;
        var          issues   = new List<string>();
        string       prevHash = new string('0', 64);

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, leaveOpen: true);
        while (reader.ReadLine() is { } line)
        {
            string trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed)) continue;
            total++;

            AuditEntry? entry;
            try
            {
                entry = JsonSerializer.Deserialize<AuditEntry>(trimmed, PebJson.Options);
            }
            catch (Exception ex)
            {
                issues.Add($"Entry {total}: JSON parse error — {ex.Message}");
                continue;
            }

            if (entry is null)
            {
                issues.Add($"Entry {total}: deserialised to null.");
                continue;
            }

            // Re-derive: hash the body WITHOUT EntryHash, exactly as JsonlAuditSink.Persist does.
            var    bodyEntry = entry with { EntryHash = null };
            string bodyJson  = JsonSerializer.Serialize(bodyEntry, PebJson.Options);
            string expected  = Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(prevHash + bodyJson)));

            if (!string.Equals(entry.PreviousEntryHash, prevHash, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(entry.EntryHash, expected, StringComparison.OrdinalIgnoreCase))
            {
                issues.Add(
                    $"Entry {total} (AuditId={entry.AuditId ?? "null"}, " +
                    $"EventType={entry.EventType}, RequestId={entry.RequestId}): " +
                    $"hash mismatch. Stored={entry.EntryHash ?? "null"} Expected={expected}");
            }

            // Advance chain using whichever hash we have so verification continues past one bad link.
            prevHash = entry.EntryHash ?? expected;
        }

        return new AuditVerificationReport
        {
            TotalEntries = total,
            BrokenLinks  = issues.Count,
            IsIntact     = issues.Count == 0,
            Issues       = issues,
            LastEntryHash = prevHash
        };
    }

    /// <summary>Print a human-readable verification report to stdout.</summary>
    public static void PrintReport(AuditVerificationReport report)
    {
        string status = report.IsIntact ? "INTACT" : "COMPROMISED";
        Console.WriteLine($"Audit chain: {status}  entries={report.TotalEntries}  broken={report.BrokenLinks}");

        if (report.Issues.Count > 0)
        {
            Console.WriteLine("Issues:");
            foreach (string issue in report.Issues)
                Console.WriteLine($"  ! {issue}");
        }
    }
}

/// <summary>Result of an audit chain verification pass.</summary>
public sealed record AuditVerificationReport
{
    public required int                    TotalEntries { get; init; }
    public required int                    BrokenLinks  { get; init; }
    public required bool                   IsIntact     { get; init; }
    public          IReadOnlyList<string>  Issues       { get; init; } = [];
    public          string                 LastEntryHash { get; init; } = new string('0', 64);
}
