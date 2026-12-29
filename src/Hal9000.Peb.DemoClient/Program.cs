using System.Text;
using Hal9000.Peb.Client;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;

Console.WriteLine("PEB Demo Client — Phase 2b: preview + live-execution round-trip (WPF approval dialog).");
Console.WriteLine();

await using var client = new PebClient(
    "demo-client",
    BrokerAuthenticationMode.ExplicitDevelopment);

try
{
    await client.ConnectAsync("0.2.0", new[]
    {
        PebCapabilities.Preview,
        PebCapabilities.Streaming,
        PebCapabilities.PowerShell,
        PebCapabilities.Cmd,
        PebCapabilities.Native
    });
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Could not connect to the Core. Is it running? ({ex.Message})");
    return 1;
}

Console.WriteLine($"Connected. Negotiated protocol v{client.NegotiatedProtocolVersion}; " +
                  $"capabilities: [{string.Join(", ", client.GrantedCapabilities)}]");
Console.WriteLine();

// ── Step 1: preview (unchanged from Phase 1, verifies the pipeline still works). ──────────
Console.WriteLine("── Step 1: PREVIEW ───────────────────────────────────────────");
var previewResponse = await client.PreviewAsync(
    RunnerKind.PowerShell,
    @"C:\Program Files\PowerShell\7\pwsh.exe",
    new[] { "-NoProfile", "-Command", "Restart-Service Spooler" },
    @"C:\Windows\System32",
    "The Print Spooler service is stopped; restarting it should restore printing.");

switch (previewResponse)
{
    case PreviewResponse preview:
        Console.WriteLine("PREVIEW succeeded (no privileged action taken):");
        Console.WriteLine($"  Would execute : {preview.WouldExecute}");
        Console.WriteLine($"  Command hash  : {preview.CommandHash}");
        Console.WriteLine($"  Audit id      : {preview.AuditId}");
        break;

    case DeniedMessage denied:
        Console.WriteLine($"DENIED: {denied.Reason} — {denied.Detail}");
        return 2;

    default:
        Console.WriteLine($"Unexpected response: {previewResponse.GetType().Name}");
        return 3;
}

Console.WriteLine();

// ── Step 2: real execution — runs whoami via cmd, streams output live. ──────────────────
Console.WriteLine("── Step 2: EXECUTE (cmd /c whoami & echo Phase 2b OK) ───────");
Console.WriteLine("  [A WPF approval dialog will appear on a separate desktop — switch to it and click Approve]");
Console.WriteLine();

var execResponse = await client.ExecuteAsync(
    runner:           RunnerKind.Cmd,
    executable:       @"C:\Windows\System32\cmd.exe",
    arguments:        new[] { "/c", "whoami & echo Phase 2b execution path working" },
    workingDirectory: @"C:\Windows\System32",
    reason:           "Phase 2a integration test: verify end-to-end execution pipeline with live output streaming.",
    onOutput: msg =>
    {
        // Decode base64 output chunk and print it live.
        string chunk = Encoding.UTF8.GetString(Convert.FromBase64String(msg.Data));
        Console.Write($"  [{msg.Stream}] {chunk}");
        if (!chunk.EndsWith('\n')) Console.WriteLine();
    },
    onQueued: msg =>
    {
        // Phase 6: the request is genuinely queued (locked screen, disconnected session, etc.) —
        // nobody has denied it. Print this instead of silently blocking so the operator knows why.
        Console.WriteLine($"  [queued] {msg.Availability} — {msg.Reason} (queued at {msg.QueuedAtUtc:O})");
    });

Console.WriteLine();
switch (execResponse)
{
    case ResultMessage result:
        Console.WriteLine($"RESULT:");
        Console.WriteLine($"  Approved at  : {result.ApprovedAtUtc:O}");
        Console.WriteLine($"  Executed at  : {result.ExecutedAtUtc:O}");
        Console.WriteLine($"  Exit code    : {result.ExitCode}");
        Console.WriteLine($"  Duration     : {result.DurationMs} ms");
        Console.WriteLine($"  Command hash : {result.CommandHash}");
        Console.WriteLine($"  Truncated    : {result.Truncated}");
        Console.WriteLine($"  Audit id     : {result.AuditId}");
        return result.ExitCode;

    case DeniedMessage denied:
        Console.WriteLine($"DENIED: {denied.Reason} — {denied.Detail}");
        return denied.Reason == DenialReason.UserDenied ? 0 : 4;

    default:
        Console.WriteLine($"Unexpected response: {execResponse.GetType().Name}");
        return 5;
}
