using Hal9000.Peb.Contracts;
using Hal9000.Peb.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.EventLog;

// ── --verify-audit: a fast, host-independent utility path — verify the chain and exit. ────────
// Deliberately runs before the generic host is built so it stays a cheap CLI command even when
// this binary is installed as a service (it will never actually be invoked that way by the SCM,
// but keeping the check first costs nothing and preserves the exact Phase 3 behaviour).
if (args.Contains("--verify-audit"))
{
    // Read-only: like --status, --verify-audit is a diagnostic and must never have the side
    // effect of seeding/ACL-ing a config file to the interactive caller's identity (see
    // PebConfigLoader.LoadReadOnly).
    Hal9000.Peb.Core.PebConfig config = PebConfigLoader.LoadReadOnly();
    string verifyPath = Path.Combine(config.AuditDirectory, "audit.jsonl");
    Console.WriteLine($"Verifying audit chain: {verifyPath}");
    Hal9000.Peb.Core.AuditVerificationReport report = AuditExporter.VerifyChain(verifyPath);
    AuditExporter.PrintReport(report);
    Environment.Exit(report.IsIntact ? 0 : 1);
}

// ── --status: Phase 6 diagnostics — reports service/pipe/session/queue/signing health without
// requiring the generic host, so it works identically whether Core is installed as a service or
// launched interactively. See DiagnosticsService for exactly what is checked and how.
if (args.Contains("--status"))
{
    Hal9000.Peb.Core.StatusReport report = await Hal9000.Peb.Core.DiagnosticsService.GatherAsync();
    Hal9000.Peb.Core.DiagnosticsService.Print(report);
    Environment.Exit(0);
}

// ── Phase 4: generic host + Windows Service integration. ──────────────────────────────────────
// AddWindowsService() only changes behaviour when the process is actually started by the Service
// Control Manager (production, after Hal9000.Peb.Installer registers "HAL9000PEB.Core"). Launched
// any other way — `dotnet run`, double-click, a debugger — it is a no-op and this runs exactly
// like the Phase 1-3 console app, including Ctrl+C shutdown via the host's default lifetime.
HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "HAL9000PEB.Core");

// Real bug found live on HAL9000 during Phase 6 service-restart verification: when actually
// running under the SCM, AddWindowsService() conditionally wires up the built-in EventLog
// logging provider with its *default* source name — the entry assembly's name
// ("Hal9000.Peb.Core") — which nothing has ever registered (the installer only registers
// PebProtocol.EventLogSource, "HAL9000 PEB", for our own EventLogAuditSink). The virtual service
// account NT SERVICE\HAL9000PEB.Core has no rights to enumerate the Security log, which
// EventLog.SourceExists() must fall through to when the queried name isn't found in an
// already-searched log — so the very first framework log write threw, unhandled, and crashed
// Core immediately after start (STATE stuck at START_PENDING, then STOPPED). Overriding
// EventLogSettings after AddWindowsService (options configuration runs in registration order, so
// this wins) points the built-in provider at the source the installer already created instead.
builder.Services.Configure<EventLogSettings>(settings =>
{
    settings.SourceName = PebProtocol.EventLogSource;
    settings.LogName = "Application";
});

builder.Services.AddHostedService<CoreHostedService>();

using IHost host = builder.Build();
await host.RunAsync();
