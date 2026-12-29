using Microsoft.Extensions.Hosting;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Phase 4: hosts <see cref="HelperPipeServer"/> inside the generic host's lifetime so the same
/// binary works interactively (dev/test) and as the SCM-managed <c>HAL9000PEB.Helper</c> service
/// installed by <c>Hal9000.Peb.Installer</c>. No behavior changes from Phase 2c — only the hosting
/// shell.
/// </summary>
internal sealed class HelperHostedService : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Console.WriteLine("HAL9000 Privileged Execution Broker — Session/Token Helper (Phase 4).");
        Console.WriteLine("Infrastructure only: token acquisition, UI projection, approved-process launch.");
        Console.WriteLine("Must run as LocalSystem (SE_TCB_PRIVILEGE + SE_ASSIGNPRIMARYTOKEN_PRIVILEGE).");
        Console.WriteLine();

        try
        {
            await HelperPipeServer.RunAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Graceful shutdown — Ctrl+C interactively, or an SCM stop request in production.
        }

        Console.WriteLine("Helper stopped.");
    }
}
