using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Session;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using System.Security.Principal;
using Hal9000.Peb.Windows;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 4: hosts the full Core pipeline (config → audit sinks → client registry → signer →
/// approval/executors → dispatch → pipe server) inside the generic host's lifetime, so the exact
/// same binary runs correctly whether launched interactively (dev/test, <c>dotnet run</c>) or by
/// the Service Control Manager (production, installed by <c>Hal9000.Peb.Installer</c>). All the
/// wiring below is unchanged from the Phase 1-3 top-level <c>Program.cs</c> — only the hosting
/// shell changed, so nothing about the pipeline's behavior is different.
/// </summary>
internal sealed class CoreHostedService : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        bool productionMode = WindowsServiceHelpers.IsWindowsService();
        PebConfig config = productionMode
            ? PebConfigLoader.LoadProduction()
            : PebConfigLoader.LoadOrDefault();

        if (productionMode)
            ProcessIdentityAccess.GrantQueryAccess(config.Clients.Where(c => c.Enabled)
                .Select(c => new SecurityIdentifier(c.AllowedUserSid!)));

        Console.WriteLine("HAL9000 Privileged Execution Broker — Core (Phase 4).");
        Console.WriteLine("Pipeline: Receive → Authenticate → Descriptor+SHA-256 → [Preview | Approve → Dispatch → Execute].");
        Console.WriteLine();

        string auditFilePath = Path.Combine(config.AuditDirectory, "audit.jsonl");

        ISecretRedactor redactor = config.EnableSecretRedaction
            ? new PatternSecretRedactor()
            : PassthroughSecretRedactor.Instance;

        var jsonlSink = new JsonlAuditSink(redactor, auditFilePath);

        // Sinks in priority order: JSONL (primary/canonical), then Event Log, then ETW.
        var sinks = new List<IAuditSink> { jsonlSink };
        if (config.EnableEventLog) sinks.Add(new EventLogAuditSink());
        if (config.EnableEtw)      sinks.Add(new EtwAuditSink());

        IAuditSink audit = sinks.Count == 1
            ? jsonlSink
            : new MultiAuditSink(sinks.ToArray());

        var registry = ClientRegistry.Load(config);
        string signingKeyPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "HAL9000PEB", "keys", "approval-signing-key.dpapi");
        using IRequestSigningAuthority signer = productionMode
            ? DpapiRequestSigner.LoadOrCreate(signingKeyPath)
            : DevSigner.Create();

        // Phase 2c: prefer Helper path; fall back to Phase 2b (WPF direct).
        IApprovalGateway         approval;
        IReadOnlyList<IExecutor> executors;
        IClientImageResolver     imageResolver;
        ISessionInfoProvider     sessionInfoProvider;

        bool helperAvailableAtStartup = HelperClient.IsAvailable();
        if (productionMode && !helperAvailableAtStartup)
            throw new InvalidOperationException(
                "PRODUCTION_HELPER_REQUIRED: the privileged Helper pipe is unavailable; " +
                "production Core will not fall back to interactive development execution.");

        if (helperAvailableAtStartup)
        {
            Console.WriteLine("[Core] Helper pipe detected — using HelperApproval + HelperExecutorProxy.");
            var helper = new HelperClient(requireProductionIdentity: productionMode);
            if (productionMode)
                await helper.VerifyIdentityAsync(stoppingToken).ConfigureAwait(false);
            approval      = new HelperApproval(helper, signer);
            executors     = new IExecutor[] { new HelperExecutorProxy(helper) };
            // Phase 4: Core's virtual service account has no SeDebugPrivilege, so identifying a
            // client process owned by a different logon session must be delegated to the Helper
            // (LocalSystem) too — see ImageResolvers.cs.
            imageResolver = new HelperImageResolver(helper);
            // Phase 6: only the Helper (Session 0, LocalSystem) can determine the console
            // session's lock state from outside that session — see SessionInspector.
            sessionInfoProvider = new HelperSessionInfoProvider(helper);
        }
        else
        {
            Console.WriteLine("[Core] Helper pipe not found — falling back to Phase 2b (WPF direct).");
            approval      = new WpfApproval(signer);
            executors     = new IExecutor[]
            {
                new PowerShellExecutor(),
                new CmdExecutor(),
                new NativeProcessExecutor()
            };
            // No Helper: Core is running interactively as the same user as its clients (dev/test),
            // so a plain in-process OpenProcess query already has the rights it needs.
            imageResolver = new LocalImageResolver();
            // Phase 6: dev-mode fallback — Core checks its OWN session directly (see
            // LocalSessionInfoProvider's remarks on why this doesn't generalize to the Helper's
            // cross-session case).
            sessionInfoProvider = new LocalSessionInfoProvider();
        }

        // Phase 6: process-wide singletons — one screen/Helper and one set of rate-limit windows
        // for the whole workstation, shared across every connection (see PipeServer remarks).
        IApprovalQueueGate queueGate = new SessionQueueGate(
            sessionInfoProvider,
            TimeSpan.FromSeconds(config.ApprovalQueue.PollIntervalSeconds),
            TimeSpan.FromMinutes(config.ApprovalQueue.MaxWaitMinutes));

        IRateLimiter? rateLimiter = config.RateLimit.Enabled
            ? new SlidingWindowRateLimiter(config.RateLimit.ToOptions())
            : null;

        var dispatch = new Dispatch(signer, executors, audit);
        var server   = new PipeServer(registry, audit, approval, dispatch, imageResolver, queueGate, rateLimiter,
            sessionInfoProvider);

        // Phase 6: admin-only diagnostics pipe — lets `hal9000-peb status`/`--status`, run as a
        // separate process, ask THIS running instance for live state (queue depth, session
        // availability) it cannot otherwise observe from outside. See AdminPipeServer/DiagnosticsService.
        var adminServer = new AdminPipeServer(
            sessionInfoProvider, queueGate, config.RateLimit.Enabled, HelperClient.IsAvailable(),
            startedAtUtc: DateTimeOffset.UtcNow);

        string configSource = File.Exists(PebConfigLoader.LocalConfigPath)
            ? PebConfigLoader.LocalConfigPath
            : File.Exists(PebConfigLoader.ProgramDataConfigPath)
                ? PebConfigLoader.ProgramDataConfigPath
                : "defaults";

        Console.WriteLine($"[config] Source:    {configSource}");
        Console.WriteLine($"[config] Audit:     {auditFilePath}");
        Console.WriteLine($"[config] Redaction: {redactor.GetType().Name}");
        Console.WriteLine($"[config] Sinks:     {string.Join(", ", sinks.Select(s => s.GetType().Name))}");
        Console.WriteLine($"Registered clients: {registry.Count}. Signing key: {signer.KeyId}.");
        Console.WriteLine($"Approval:  {approval.GetType().Name}.");
        Console.WriteLine($"Executors: {string.Join(", ", executors.Select(e => e.GetType().Name))}.");
        Console.WriteLine($"[Phase6]   SessionInfoProvider: {sessionInfoProvider.GetType().Name}; " +
            $"ApprovalQueue: poll={config.ApprovalQueue.PollIntervalSeconds}s, maxWait={config.ApprovalQueue.MaxWaitMinutes}m; " +
            $"RateLimit: {(config.RateLimit.Enabled ? "enabled" : "DISABLED")}.");
        Console.WriteLine();

        try
        {
            await Task.WhenAll(
                server.RunAsync(stoppingToken),
                adminServer.RunAsync(stoppingToken)
            ).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Graceful shutdown — Ctrl+C interactively, or an SCM stop request in production.
        }

        Console.WriteLine("Core stopped.");
    }
}
