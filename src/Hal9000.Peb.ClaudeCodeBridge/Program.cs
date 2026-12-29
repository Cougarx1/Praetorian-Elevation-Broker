// Hal9000.Peb.ClaudeCodeBridge — general-purpose CLI driver for the PEB, built so an AI client
// without a fixed signed executable path (Claude Code, driven via its own Bash tool) can submit
// arbitrary ExecRequests, instead of being limited to Hal9000.Peb.DemoClient's one hardcoded
// scenario. Flags in, structured output out — no interactive prompts, safe to drive from a
// non-interactive tool call.
//
// Current version deliberately stays flags-based (Commodore's explicit preference, 2026-07-13):
// a future packaged/deliverable version may take a JSON request or richer options; not now.

using System.Text;
using System.Text.Json;
using Hal9000.Peb.Client;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;

var options = CliOptions.Parse(args);
if (options is null)
{
    CliOptions.PrintUsage();
    return 64; // EX_USAGE
}

await using var client = new PebClient(options.ClientId);

try
{
    await client.ConnectAsync("1.0.0", new[]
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
    Console.Error.WriteLine($"Could not connect/authenticate to the PEB Core ({ex.Message}).");
    EmitResultJson(new
    {
        type = "ConnectFailed",
        error = ex.Message
    });
    return 1;
}

Console.WriteLine(
    $"Connected as '{options.ClientId}'. Negotiated protocol v{client.NegotiatedProtocolVersion}; " +
    $"capabilities: [{string.Join(", ", client.GrantedCapabilities)}]");

if (options.Preview)
{
    var previewResponse = await client.PreviewAsync(
        options.Runner, options.Executable, options.Arguments, options.WorkingDirectory, options.Reason);

    switch (previewResponse)
    {
        case PreviewResponse preview:
            Console.WriteLine($"PREVIEW (no privileged action taken): {preview.WouldExecute}");
            EmitResultJson(new
            {
                type = "Preview",
                wouldExecute = preview.WouldExecute,
                commandHash = preview.CommandHash,
                auditId = preview.AuditId
            });
            return 0;

        case DeniedMessage denied:
            Console.Error.WriteLine($"DENIED: {denied.Reason} — {denied.Detail}");
            EmitResultJson(new { type = "Denied", reason = denied.Reason.ToString(), detail = denied.Detail });
            return 2;

        default:
            Console.Error.WriteLine($"Unexpected response: {previewResponse.GetType().Name}");
            return 3;
    }
}

Console.WriteLine("Submitting for real execution — an approval dialog may appear now.");

var execResponse = await client.ExecuteAsync(
    runner:           options.Runner,
    executable:       options.Executable,
    arguments:        options.Arguments,
    workingDirectory: options.WorkingDirectory,
    reason:           options.Reason,
    onOutput: msg =>
    {
        string chunk = Encoding.UTF8.GetString(Convert.FromBase64String(msg.Data));
        Console.Write($"[{msg.Stream}] {chunk}");
        if (!chunk.EndsWith('\n')) Console.WriteLine();
    },
    onQueued: msg =>
    {
        Console.WriteLine($"[queued] {msg.Availability} — {msg.Reason} (queued at {msg.QueuedAtUtc:O})");
    });

switch (execResponse)
{
    case ResultMessage result:
        Console.WriteLine(
            $"RESULT: exit={result.ExitCode} duration={result.DurationMs}ms hash={result.CommandHash} " +
            $"audit={result.AuditId}");
        EmitResultJson(new
        {
            type = "Result",
            approved = result.Approved,
            exitCode = result.ExitCode,
            durationMs = result.DurationMs,
            commandHash = result.CommandHash,
            truncated = result.Truncated,
            approvedAtUtc = result.ApprovedAtUtc,
            executedAtUtc = result.ExecutedAtUtc,
            auditId = result.AuditId
        });
        return result.ExitCode;

    case DeniedMessage denied:
        Console.Error.WriteLine($"DENIED: {denied.Reason} — {denied.Detail}");
        EmitResultJson(new { type = "Denied", reason = denied.Reason.ToString(), detail = denied.Detail });
        return denied.Reason == DenialReason.UserDenied ? 10 : 4;

    default:
        Console.Error.WriteLine($"Unexpected response: {execResponse.GetType().Name}");
        return 5;
}

// Single-line, greppable JSON summary on stdout — this is what the calling tool should parse,
// rather than screen-scraping the human-readable lines above.
static void EmitResultJson(object payload)
    => Console.WriteLine("RESULT_JSON: " + JsonSerializer.Serialize(payload));

/// <summary>Minimal flags parser — no third-party CLI library, this is a small, single-purpose tool.</summary>
internal sealed class CliOptions
{
    public required string ClientId { get; init; }
    public required RunnerKind Runner { get; init; }
    public required string Executable { get; init; }
    public required string WorkingDirectory { get; init; }
    public required string Reason { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public bool Preview { get; init; }

    public static void PrintUsage()
    {
        Console.Error.WriteLine("""
            Hal9000.Peb.ClaudeCodeBridge — submit a PEB preview or execution request.

            Required:
              --runner <powershell|windowspowershell|cmd|native>
              --exe <path-to-executable>
              --reason <text>                 mandatory justification, shown in the approval dialog

            Optional:
              --client-id <id>                default: claude-code-bridge
              --cwd <path>                    default: current directory
              --arg <value>                   repeatable, appended in order
              --preview                       preview only, no privileged effect, no approval dialog

            Example:
              Hal9000.Peb.ClaudeCodeBridge.exe --runner cmd --exe C:\Windows\System32\cmd.exe \
                --arg /c --arg "echo hello" --reason "sanity check" --preview
            """);
    }

    public static CliOptions? Parse(string[] args)
    {
        string clientId = "claude-code-bridge";
        RunnerKind? runner = null;
        string? exe = null;
        string cwd = Environment.CurrentDirectory;
        string? reason = null;
        var arguments = new List<string>();
        bool preview = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--client-id" when i + 1 < args.Length:
                    clientId = args[++i];
                    break;
                case "--runner" when i + 1 < args.Length:
                    if (!Enum.TryParse<RunnerKind>(args[++i], ignoreCase: true, out var parsedRunner))
                        return null;
                    runner = parsedRunner;
                    break;
                case "--exe" when i + 1 < args.Length:
                    exe = args[++i];
                    break;
                case "--cwd" when i + 1 < args.Length:
                    cwd = args[++i];
                    break;
                case "--reason" when i + 1 < args.Length:
                    reason = args[++i];
                    break;
                case "--arg" when i + 1 < args.Length:
                    arguments.Add(args[++i]);
                    break;
                case "--preview":
                    preview = true;
                    break;
                default:
                    return null;
            }
        }

        if (runner is null || exe is null || string.IsNullOrWhiteSpace(reason))
            return null;

        return new CliOptions
        {
            ClientId         = clientId,
            Runner           = runner.Value,
            Executable       = exe,
            WorkingDirectory = cwd,
            Reason           = reason,
            Arguments        = arguments,
            Preview          = preview
        };
    }
}
