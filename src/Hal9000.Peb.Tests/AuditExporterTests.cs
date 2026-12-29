using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "AuditExporter chain verification/tamper detection." audit.jsonl is a
/// tamper-evident hash chain (EntryHash = SHA256(prevHash + bodyJson)); these tests build a real
/// chain via <see cref="JsonlAuditSink"/> (not hand-crafted JSON) and then attack it the way an
/// adversary with filesystem access after the fact would.
/// </summary>
public sealed class AuditExporterTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("peb-audit-tests-").FullName;
    private string JsonlPath => Path.Combine(_dir, "audit.jsonl");

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private JsonlAuditSink NewSink() => new(PassthroughSecretRedactor.Instance, JsonlPath);

    private static ExecRequest Req() => TestFakes.ExecRequest();
    private static ClientRegistration Client() => TestFakes.DemoClient();

    [Fact]
    public void VerifyChain_OnAFreshlyWrittenChain_IsIntact()
    {
        var sink = NewSink();
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "awaiting_approval");
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Denied, Req(), Client(), "user_denied");
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "preview");

        var report = AuditExporter.VerifyChain(JsonlPath);

        Assert.True(report.IsIntact);
        Assert.Equal(3, report.TotalEntries);
        Assert.Equal(0, report.BrokenLinks);
    }

    [Fact]
    public void VerifyChain_DetectsAnEditedField_InAMiddleEntry()
    {
        var sink = NewSink();
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "one");
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "two");
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "three");

        // Simulate an adversary editing the "note"-bearing entry directly on disk after the fact.
        // PebJson.Options uses JsonSerializerDefaults.Web (camelCase property names).
        string[] lines = File.ReadAllLines(JsonlPath);
        lines[1] = lines[1].Replace("\"reason\":\"unit test\"", "\"reason\":\"tampered reason\"");
        File.WriteAllLines(JsonlPath, lines);

        var report = AuditExporter.VerifyChain(JsonlPath);

        Assert.False(report.IsIntact);
        Assert.True(report.BrokenLinks >= 1);
    }

    [Fact]
    public void VerifyChain_TamperingOneEntry_IsolatesExactlyThatEntry_WithoutFalselyFlaggingDownstreamEntries()
    {
        // VerifyChain advances the chain using each entry's own STORED EntryHash (not the hash it
        // just recomputed) specifically so that one tampered entry doesn't cascade into false
        // positives for every untouched entry after it (see the "Advance chain using whichever
        // hash we have" comment in AuditExporter.VerifyChain). A forensic analyst gets told
        // exactly which entry was altered, not "everything from here on is suspect."
        var sink = NewSink();
        for (int i = 0; i < 5; i++)
            sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), $"entry-{i}");

        string[] lines = File.ReadAllLines(JsonlPath);
        lines[1] = lines[1].Replace("\"reason\":\"unit test\"", "\"reason\":\"tampered\"");
        File.WriteAllLines(JsonlPath, lines);

        var report = AuditExporter.VerifyChain(JsonlPath);

        Assert.False(report.IsIntact);
        Assert.Equal(1, report.BrokenLinks);
        Assert.Contains("Entry 2", report.Issues[0]); // 1-indexed: the second line is the tampered one
    }

    [Fact]
    public void VerifyChain_OnANonExistentFile_ReportsTheMissingFileAsAnIssue()
    {
        var report = AuditExporter.VerifyChain(Path.Combine(_dir, "does-not-exist.jsonl"));

        Assert.Equal(0, report.TotalEntries);
        Assert.False(report.IsIntact);
        Assert.NotEmpty(report.Issues);
        Assert.Contains("not found", report.Issues[0], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VerifyChain_IgnoresBlankLines_BetweenEntries()
    {
        var sink = NewSink();
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "one");
        File.AppendAllText(JsonlPath, Environment.NewLine + Environment.NewLine);
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "two");

        var report = AuditExporter.VerifyChain(JsonlPath);

        Assert.True(report.IsIntact);
        Assert.Equal(2, report.TotalEntries);
    }

    [Fact]
    public void VerifyChain_DetectsATruncatedFinalEntry_AsAParseError()
    {
        var sink = NewSink();
        sink.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "one");
        File.AppendAllText(JsonlPath, "{\"AuditId\":\"deadbeef\",\"EventType\""); // truncated JSON, no newline

        var report = AuditExporter.VerifyChain(JsonlPath);

        Assert.False(report.IsIntact);
        Assert.Contains(report.Issues, i => i.Contains("parse error", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RestartContinuesVerifiedTailWithoutChangingExistingBytes()
    {
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "before");
        byte[] original = File.ReadAllBytes(JsonlPath);
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Request, Req(), Client(), "after");
        Assert.Equal(original, File.ReadAllBytes(JsonlPath)[..original.Length]);
        var report = AuditExporter.VerifyChain(JsonlPath);
        Assert.True(report.IsIntact);
        Assert.Equal(2, report.TotalEntries);
    }

    [Fact]
    public void RestartRejectsTamperingWithoutRewritingHistory()
    {
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "before");
        File.WriteAllText(JsonlPath, File.ReadAllText(JsonlPath).Replace("unit test", "tampered"));
        byte[] original = File.ReadAllBytes(JsonlPath);
        Assert.Throws<InvalidDataException>(() => NewSink());
        Assert.Equal(original, File.ReadAllBytes(JsonlPath));
    }

    [Fact]
    public void VerifierRejectsIncorrectPreviousLinkEvenWithRecomputedBodyHash()
    {
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "before");
        var entry = System.Text.Json.JsonSerializer.Deserialize<Hal9000.Peb.Contracts.Audit.AuditEntry>(
            File.ReadAllText(JsonlPath), PebJson.Options)! with { PreviousEntryHash = new string('a', 64), EntryHash = null };
        string body = System.Text.Json.JsonSerializer.Serialize(entry, PebJson.Options);
        string hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes(new string('0', 64) + body)));
        File.WriteAllText(JsonlPath, System.Text.Json.JsonSerializer.Serialize(entry with { EntryHash = hash }, PebJson.Options));
        Assert.False(AuditExporter.VerifyChain(JsonlPath).IsIntact);
        Assert.Throws<InvalidDataException>(() => NewSink());
    }

    [Theory]
    [InlineData("{\"incomplete\":")]
    [InlineData("{\"auditId\":\"one\",\"auditId\":\"two\"}")]
    public void RestartRejectsMalformedOrDuplicateProperties(string content)
    {
        File.WriteAllText(JsonlPath, content);
        Assert.Throws<InvalidDataException>(() => NewSink());
        Assert.Equal(content, File.ReadAllText(JsonlPath));
    }

    [Fact]
    public void StaleWriterCannotForkChain()
    {
        var first = NewSink();
        var stale = NewSink();
        first.Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "first");
        Assert.Throws<InvalidDataException>(() => stale.Write(
            Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "stale"));
        Assert.True(AuditExporter.VerifyChain(JsonlPath).IsIntact);
    }

    [Fact]
    public void MissingFileDuringWriteCannotSilentlyStartNewChain()
    {
        var sink = NewSink();
        File.Delete(JsonlPath);
        Assert.Throws<FileNotFoundException>(() => sink.Write(
            Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "missing"));
        Assert.False(File.Exists(JsonlPath));
    }

    [Fact]
    public void ValidLastEntryWithoutNewlineIsPreservedAndSeparatedOnResume()
    {
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "before");
        File.WriteAllText(JsonlPath, File.ReadAllText(JsonlPath).TrimEnd('\r', '\n'));
        byte[] original = File.ReadAllBytes(JsonlPath);
        NewSink().Write(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, Req(), Client(), "after");
        Assert.Equal(original, File.ReadAllBytes(JsonlPath)[..original.Length]);
        Assert.True(AuditExporter.VerifyChain(JsonlPath).IsIntact);
    }
}
