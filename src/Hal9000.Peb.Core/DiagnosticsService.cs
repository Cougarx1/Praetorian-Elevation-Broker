using System.IO.Pipes;
using System.ServiceProcess;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Admin;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 6: <c>hal9000-peb status</c>/<c>--status</c> support. Answers the design instruction for
/// a diagnostic surface reporting "Core/Helper service status, installed version, signing
/// certificate status, active session ID, InteractiveSessionInfo, CanDisplayUi, approval queue
/// length, pipe connectivity, config validity, Event Log source status."
/// <para>
/// Two kinds of checks, run side by side: (1) things only a LIVE Core process can answer
/// authoritatively (queue depth, current session availability) — fetched over the admin pipe via
/// <see cref="AdminPipeServer"/>, best-effort; and (2) things any process can check independently
/// (SCM service state, Event Log source, config file validity, binary Authenticode status) —
/// checked directly here regardless of whether Core is currently running. If the admin pipe is
/// unreachable, group (1) is reported as unavailable rather than guessed at — consistent with the
/// broader Phase 6 instruction to prefer explicit "don't know" over an unsafe assumption.
/// </para>
/// </summary>
public static class DiagnosticsService
{
    public static async Task<StatusReport> GatherAsync(CancellationToken cancellationToken = default)
    {
        PebConfig? config = null;
        string? configError = null;
        string configSource;
        try
        {
            // Read-only: --status must never write/ACL a config file as a side effect (see
            // PebConfigLoader.LoadReadOnly doc comment — this exact side effect crashed the real
            // Core service live on HAL9000 during Phase 6 verification).
            config = PebConfigLoader.LoadReadOnly();
            configSource = File.Exists(PebConfigLoader.LocalConfigPath)
                ? PebConfigLoader.LocalConfigPath
                : File.Exists(PebConfigLoader.ProgramDataConfigPath)
                    ? PebConfigLoader.ProgramDataConfigPath
                    : "defaults (none found on disk)";
        }
        catch (Exception ex)
        {
            configError = ex.Message;
            configSource = "unknown";
        }

        bool clientPipeExists  = File.Exists($@"\\.\pipe\{PebProtocol.ClientPipeName}");
        bool controlPipeExists = HelperClient.IsAvailable();
        bool eventLogSourceExists = TryEventLogSourceExists();

        ServiceStatusInfo coreService   = QueryServiceStatus(PebProtocol.CoreServiceName);
        ServiceStatusInfo helperService = QueryServiceStatus(PebProtocol.HelperServiceName);

        var signing = new List<BinarySigningStatus>
        {
            CheckBinarySigning("Hal9000.Peb.Core.exe"),
            CheckBinarySigning("Hal9000.Peb.Helper.exe"),
            CheckBinarySigning("Hal9000.Peb.ApprovalUi.exe"),
            CheckBinarySigning("Hal9000.Peb.Installer.exe")
        };

        // ── Try the admin pipe first: authoritative, live state from a running Core. ────────
        StatusResponse? live = await TryQueryAdminPipeAsync(cancellationToken).ConfigureAwait(false);

        InteractiveSessionInfo sessionInfo;
        string sessionInfoSource;
        if (live is not null)
        {
            sessionInfo = live.SessionInfo;
            sessionInfoSource = $"live Core process (pid {live.ProcessId}, via admin pipe)";
        }
        else
        {
            // Core isn't reachable over the admin pipe (not running, or this account lacks
            // access) — fall back to checking session state ourselves so `--status` is still
            // useful when Core is down. Prefer the Helper if it's up; otherwise check our own
            // session, same fallback logic CoreHostedService uses.
            ISessionInfoProvider fallbackProvider = controlPipeExists
                ? new HelperSessionInfoProvider(new HelperClient(requireProductionIdentity: true))
                : new LocalSessionInfoProvider();
            sessionInfo = await fallbackProvider.GetDiagnosticSessionInfoAsync(cancellationToken).ConfigureAwait(false);
            sessionInfoSource = controlPipeExists
                ? "queried directly from the Helper (Core's admin pipe was not reachable)"
                : "queried from this process's own session (neither Core's admin pipe nor the Helper was reachable)";
        }

        return new StatusReport
        {
            CoreVersion            = typeof(DiagnosticsService).Assembly.GetName().Version?.ToString() ?? "unknown",
            ConfigSource           = configSource,
            ConfigValid            = configError is null,
            ConfigError            = configError,
            RegisteredClientCount  = config?.Clients.Count,
            ClientPipeExists       = clientPipeExists,
            ControlPipeExists      = controlPipeExists,
            AdminPipeReachable     = live is not null,
            EventLogSourceExists   = eventLogSourceExists,
            CoreService            = coreService,
            HelperService          = helperService,
            BinarySigning          = signing,
            SessionInfo            = sessionInfo,
            SessionInfoSource      = sessionInfoSource,
            ApprovalQueueLength    = live?.ApprovalQueueLength,
            RateLimitEnabled       = live?.RateLimitEnabled ?? config?.RateLimit.Enabled,
            LiveProcessId          = live?.ProcessId,
            LiveStartedAtUtc       = live?.StartedAtUtc,
            LiveSessionProviderKind = live?.SessionInfoProviderKind
        };
    }

    public static void Print(StatusReport r)
    {
        Console.WriteLine("HAL9000 PEB — status");
        Console.WriteLine("=====================");
        Console.WriteLine($"Core version:            {r.CoreVersion}");
        Console.WriteLine();

        Console.WriteLine("-- Services --");
        Console.WriteLine($"Core service   ({PebProtocol.CoreServiceName}):   {r.CoreService}");
        Console.WriteLine($"Helper service ({PebProtocol.HelperServiceName}): {r.HelperService}");
        Console.WriteLine();

        Console.WriteLine("-- Pipes --");
        Console.WriteLine($"Client pipe    (\\\\.\\pipe\\{PebProtocol.ClientPipeName}):  {(r.ClientPipeExists ? "listening" : "NOT listening")}");
        Console.WriteLine($"Control pipe   (\\\\.\\pipe\\{PebProtocol.ControlPipeName}): {(r.ControlPipeExists ? "listening (Helper reachable)" : "NOT listening (Helper unreachable)")}");
        Console.WriteLine($"Admin pipe     (\\\\.\\pipe\\{PebProtocol.AdminPipeName}):    {(r.AdminPipeReachable ? "reachable" : "NOT reachable — live fields below are unavailable")}");
        Console.WriteLine();

        Console.WriteLine("-- Config --");
        Console.WriteLine($"Source:            {r.ConfigSource}");
        Console.WriteLine($"Valid:             {(r.ConfigValid ? "yes" : $"NO — {r.ConfigError}")}");
        Console.WriteLine($"Registered clients: {r.RegisteredClientCount?.ToString() ?? "unknown"}");
        Console.WriteLine();

        Console.WriteLine("-- Event Log --");
        Console.WriteLine($"Source '{PebProtocol.EventLogSource}' registered: {(r.EventLogSourceExists ? "yes" : "NO")}");
        Console.WriteLine();

        Console.WriteLine("-- Binary signing (Authenticode) --");
        foreach (var b in r.BinarySigning)
        {
            Console.WriteLine($"{b.FileName,-32} {b.Summary}");
        }
        Console.WriteLine();

        Console.WriteLine("-- Interactive session availability --");
        Console.WriteLine($"Source:            {r.SessionInfoSource}");
        Console.WriteLine($"SessionId:         {r.SessionInfo.SessionId}");
        Console.WriteLine($"Availability:      {r.SessionInfo.Availability}");
        Console.WriteLine($"CanDisplayUi:      {r.SessionInfo.CanDisplayUi}");
        Console.WriteLine($"IsLoggedIn/Active/Locked/Unlocked/Remote/ShellRunning: " +
            $"{r.SessionInfo.IsLoggedIn}/{r.SessionInfo.IsActive}/{r.SessionInfo.IsLocked}/" +
            $"{r.SessionInfo.IsUnlocked}/{r.SessionInfo.IsRemote}/{r.SessionInfo.ShellRunning}");
        if (r.SessionInfo.UnavailableReason is not null)
            Console.WriteLine($"Reason:            {r.SessionInfo.UnavailableReason}");
        Console.WriteLine();

        Console.WriteLine("-- Live Core state (via admin pipe) --");
        if (r.AdminPipeReachable)
        {
            Console.WriteLine($"Process ID:            {r.LiveProcessId}");
            Console.WriteLine($"Started (UTC):          {r.LiveStartedAtUtc:O}");
            Console.WriteLine($"SessionInfoProvider:    {r.LiveSessionProviderKind}");
            Console.WriteLine($"Approval queue length:  {r.ApprovalQueueLength}");
            Console.WriteLine($"Rate limiting:          {(r.RateLimitEnabled == true ? "enabled" : "DISABLED")}");
        }
        else
        {
            Console.WriteLine("Not available — Core is not running, or this account cannot reach the admin pipe.");
            // Fail-closed reporting: r.RateLimitEnabled is null both when the config genuinely
            // disables rate limiting is indistinguishable from "we never actually loaded a
            // config to check" unless we look at ConfigValid too — printing "DISABLED" for the
            // latter would misreport a genuinely unknown state as a confirmed one. Found live on
            // HAL9000 during Phase 6 verification (a stale, ACL-blocked peb-config.json made
            // config load fail, and this line still confidently printed "DISABLED").
            string rateLimitDisplay = !r.ConfigValid
                ? "unknown (config failed to load)"
                : r.RateLimitEnabled == true ? "enabled" : "DISABLED";
            Console.WriteLine($"Rate limiting (from config, not live): {rateLimitDisplay}");
        }
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private static async Task<StatusResponse?> TryQueryAdminPipeAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(
                ".", PebProtocol.AdminPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));

            await pipe.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);
            await AdminChannel.WriteAsync(
                pipe, new StatusRequest { RequestId = Guid.NewGuid() }, timeoutCts.Token).ConfigureAwait(false);

            AdminMessage? response = await AdminChannel.ReadAsync(pipe, timeoutCts.Token).ConfigureAwait(false);
            return response as StatusResponse;
        }
        catch (Exception)
        {
            // Not running, ACL denied, timed out, or any other reason — report as unreachable,
            // never guess at live state we could not actually observe.
            return null;
        }
    }

    private static bool TryEventLogSourceExists()
    {
        try
        {
            return System.Diagnostics.EventLog.SourceExists(PebProtocol.EventLogSource);
        }
        catch
        {
            // Querying the Event Log source table itself needs local admin on some Windows
            // versions; treat "can't tell" as "false" (fail closed on the diagnostic, not silently
            // claim it's fine).
            return false;
        }
    }

    private static ServiceStatusInfo QueryServiceStatus(string serviceName)
    {
        try
        {
            using var sc = new ServiceController(serviceName);
            // Touching .Status forces a live query; throws InvalidOperationException if the
            // service is not installed at all.
            ServiceControllerStatus status = sc.Status;
            return new ServiceStatusInfo(Installed: true, Status: status.ToString(), Error: null);
        }
        catch (InvalidOperationException ex)
        {
            return new ServiceStatusInfo(Installed: false, Status: "NotInstalled", Error: ex.Message);
        }
        catch (Exception ex)
        {
            return new ServiceStatusInfo(Installed: null, Status: "Unknown", Error: ex.Message);
        }
    }

    private static BinarySigningStatus CheckBinarySigning(string fileName)
    {
        string? path = LocateBinary(fileName);
        if (path is null)
            return new BinarySigningStatus(fileName, Found: false, Signed: null, Thumbprint: null,
                NotAfterUtc: null, Error: "File not found next to the running executable or in the dev-build tree.");

        try
        {
            AuthenticodeIdentity identity = AuthenticodeVerifier.Verify(path);
            return new BinarySigningStatus(fileName, Found: true, Signed: true,
                Thumbprint: identity.Thumbprint, NotAfterUtc: identity.SignerNotAfter.UtcDateTime, Error: null);
        }
        catch (Exception ex)
        {
            return new BinarySigningStatus(fileName, Found: true, Signed: false, Thumbprint: null,
                NotAfterUtc: null, Error: $"Not Authenticode-signed or unreadable: {ex.Message}");
        }
    }

    /// <summary>
    /// Mirrors <c>Hal9000.Peb.Installer.ExeLocator</c>'s adjacent-first / dev-build-tree-second
    /// pattern. In a single-folder publish, all four shipped binaries sit next to whichever one
    /// is currently running (<see cref="AppContext.BaseDirectory"/>) — but in the dev build tree
    /// each project has its own separate <c>bin\{cfg}\net10.0-windows\</c> output folder, so a
    /// naive adjacent-only lookup (the original Phase 6 implementation) reports every binary
    /// except the one actually running as "NOT FOUND" — confirmed live on HAL9000 during Phase 6
    /// verification. The project directory name always matches the binary name without ".exe".
    /// </summary>
    private static string? LocateBinary(string fileName)
    {
        string adjacent = Path.Combine(AppContext.BaseDirectory, fileName);
        if (File.Exists(adjacent)) return adjacent;

        string projectDirName = Path.GetFileNameWithoutExtension(fileName);
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 4 && dir?.Parent is not null; i++) dir = dir.Parent;

        if (dir is not null)
        {
            foreach (string cfg in new[] { "Release", "Debug" })
            {
                string candidate = Path.Combine(dir.FullName, projectDirName, "bin", cfg, "net10.0-windows", fileName);
                if (File.Exists(candidate)) return candidate;
            }
        }

        return null;
    }
}

public sealed record ServiceStatusInfo(bool? Installed, string Status, string? Error)
{
    public override string ToString()
        => Error is null ? Status : $"{Status} ({Error})";
}

public sealed record BinarySigningStatus(
    string FileName, bool Found, bool? Signed, string? Thumbprint, DateTimeOffset? NotAfterUtc, string? Error)
{
    public string Summary =>
        !Found ? "NOT FOUND" :
        Signed == true ? $"signed (thumbprint {Thumbprint}, expires {NotAfterUtc:yyyy-MM-dd})" :
        $"UNSIGNED or unreadable — {Error}";
}

/// <summary>Full snapshot returned by <see cref="DiagnosticsService.GatherAsync"/>.</summary>
public sealed class StatusReport
{
    public required string CoreVersion { get; init; }

    public required string ConfigSource { get; init; }
    public required bool ConfigValid { get; init; }
    public string? ConfigError { get; init; }
    public int? RegisteredClientCount { get; init; }

    public required bool ClientPipeExists { get; init; }
    public required bool ControlPipeExists { get; init; }
    public required bool AdminPipeReachable { get; init; }
    public required bool EventLogSourceExists { get; init; }

    public required ServiceStatusInfo CoreService { get; init; }
    public required ServiceStatusInfo HelperService { get; init; }

    public required IReadOnlyList<BinarySigningStatus> BinarySigning { get; init; }

    public required InteractiveSessionInfo SessionInfo { get; init; }
    public required string SessionInfoSource { get; init; }

    /// <summary><see langword="null"/> when the admin pipe is unreachable — never guessed at.</summary>
    public int? ApprovalQueueLength { get; init; }
    public bool? RateLimitEnabled { get; init; }
    public int? LiveProcessId { get; init; }
    public DateTimeOffset? LiveStartedAtUtc { get; init; }
    public string? LiveSessionProviderKind { get; init; }
}
