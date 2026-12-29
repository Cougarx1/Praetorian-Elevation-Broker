using System.Security.Principal;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Installer;

// HAL9000 PEB Installer — design §13: "the installer is the only elevation-requiring step."
// It registers the split service (PEB Core under a virtual account, the Session/Token Helper
// under LocalSystem), configures Windows Service Recovery for both, registers the Event Log
// source, and locks down %ProgramData%\HAL9000PEB. After verified configuration and ACL setup,
// it starts Helper then Core. Invoking the elevated signed installer authorizes this lifecycle.

// All direct entry paths require the exact production identity to be bound before
// elevation/state discovery. Release authentication still applies after this policy gate.
try { _ = PublisherPolicy.Production(); }
catch (Exception error) { Console.Error.WriteLine("[installer] " + error.Message); return 1; }

if (args.Length == 1 && args[0] == "--verify-release")
{
    try
    {
        string processPath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve the executing installer path.");
        string releaseDirectory = AppContext.BaseDirectory;
        ReleaseManifestVerifier.RequireCanonicalRunningInstaller(releaseDirectory, processPath);
        AuthenticodeIdentity installerIdentity = ReleasePackage.VerifyPreTrust(releaseDirectory);
        ReleasePackage.VerifySystemTrust(releaseDirectory);
        Console.WriteLine(
            $"Authenticated release verified under signer {installerIdentity.Thumbprint}.");
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"[installer] Release verification failed: {ex.Message}");
        return 1;
    }
}

// Shared with the Helper (ControlPipeAcl resolves the same name to ACL the control pipe).
string CoreServiceName   = PebProtocol.CoreServiceName;
string HelperServiceName = PebProtocol.HelperServiceName;
var services = new ServiceInstaller();

if (args.Contains("--uninstall") || args.Contains("--uninstall-ui") || args.Contains("--uninstall-confirmed"))
{
    try { _ = ReleasePackage.VerifyPreTrust(AppContext.BaseDirectory); ReleasePackage.VerifySystemTrust(AppContext.BaseDirectory); }
    catch (Exception error) { Console.Error.WriteLine("[installer] Release verification failed: " + error.Message); return 1; }
}

if (args.SequenceEqual(new[] { "--uninstall-ui" })) return WindowsAppLifecycle.UninstallInteractive(confirmed: false);
if (args.SequenceEqual(new[] { "--uninstall-confirmed" })) return WindowsAppLifecycle.UninstallInteractive(confirmed: true);

if (!IsElevated())
{
    Console.Error.WriteLine("HAL9000 PEB Installer must be run from an elevated (Administrator) prompt.");
    return 1;
}

InstallerOptions options;
try
{
    options = InstallerOptions.Parse(args);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[installer] Invalid production arguments: {ex.Message}");
    return 64;
}

if (options.Uninstall)
{
    Console.WriteLine("Uninstalling HAL9000 PEB services...");
    try { services.Uninstall(CoreServiceName, HelperServiceName); }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"[installer] Uninstall failed: {ex.Message}");
        services.ReportState(CoreServiceName, HelperServiceName);
        return 1;
    }
    Console.WriteLine("Done. %ProgramData%\\HAL9000PEB and the Event Log source were left in place.");
    return 0;
}

Console.WriteLine("HAL9000 PEB production installer.");
Console.WriteLine();

string releaseSource = AppContext.BaseDirectory;
Console.WriteLine($"[installer] Signed release source: {releaseSource}");
Console.WriteLine();

AuthenticodeIdentity releaseIdentity;
TransitionResult transition;
try
{
    string processPath = Environment.ProcessPath
        ?? throw new InvalidOperationException("Cannot resolve the executing installer path.");
    ReleaseManifestVerifier.RequireCanonicalRunningInstaller(releaseSource, processPath);
    releaseIdentity = ReleasePackage.VerifyPreTrust(releaseSource);
    // Direct Installer never installs trust; use Setup for its informed trust-authorization flow.
    ReleasePackage.VerifySystemTrust(releaseSource);
    transition = PublisherTransition.Inspect(options.AllowedUserSid!.Value);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[installer] Authenticated release binding failed: {ex.Message}");
    return 1;
}

// ── Phase 6: preflight validation (design instruction: "do not partially install if
//    prerequisites fail"). Every check is read-only; nothing below this point has run yet, so an
//    abort here leaves the machine exactly as it was found. ────────────────────────────────────
var preflightChecks = Preflight.RunAll(releaseSource);
Preflight.PrintAndEvaluate(preflightChecks, out bool preflightPassed);
if (!preflightPassed)
{
    return 1;
}

string configPath = Path.Combine(ProgramDataProvisioner.DataDirectory, "peb-config.json");
ConfigDeployer.PreparedConfig prepared;
try
{
    string target = ReleaseImageProvisioner.GetVersionedInstallDirectory();
    string bridge = ExeLocator.LocateBridgeExeOrNull(releaseSource)
        ?? throw new InvalidOperationException("Signed release requires the production bridge.");
    prepared = ConfigDeployer.PrepareTransition(transition, configPath, ExeLocator.LocateConfigTemplateOrNull(releaseSource),
        Path.Combine(target, Path.GetFileName(bridge)), releaseIdentity.Thumbprint, releaseIdentity.Publisher,
        options.AllowedUserSid!.Value, System.Diagnostics.FileVersionInfo.GetVersionInfo(bridge).FileVersion!);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[installer] Configuration preflight failed before service mutation: {ex.Message}");
    return 1;
}

string installDirectory;
try
{
    installDirectory = ReleaseImageProvisioner.Provision(releaseSource, options.AllowedUserSid!);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[installer] Protected release-image provisioning failed: {ex.Message}");
    return 1;
}

var installedPreflight = Preflight.RunAll(installDirectory);
Preflight.PrintAndEvaluate(installedPreflight, out bool installedPreflightPassed);
if (!installedPreflightPassed)
{
    Console.Error.WriteLine("[installer] Copied release image did not pass production preflight.");
    return 1;
}

string coreExe   = ExeLocator.LocateCoreExe(installDirectory);
string helperExe = ExeLocator.LocateHelperExe(installDirectory);
Console.WriteLine($"[installer] Core exe:   {coreExe}");
Console.WriteLine($"[installer] Helper exe: {helperExe}");

// ── Register the two services. Core under a virtual account (design §6.1 — no SeTcbPrivilege);
//    Helper under LocalSystem (the one unavoidable SYSTEM surface, isolated to this component). ─
try
{
    // Re-observe before stopping services; never use a changed registration/configuration.
    TransitionResult current = PublisherTransition.Inspect(options.AllowedUserSid!.Value, preparedTarget: true);
    if (current.PreviousVersion != transition.PreviousVersion ||
        !System.Linq.Enumerable.SequenceEqual(current.OriginalConfig ?? [], transition.OriginalConfig ?? []))
        throw new InvalidOperationException("Installed state changed after transition validation.");
    services.RegisterServicesPreservingSecurity(transition.PreviousVersion is not null,
        new(CoreServiceName, "HAL9000 PEB Core", ServiceInstaller.FormatBinaryPath(coreExe), $@"NT SERVICE\{CoreServiceName}"),
        new(HelperServiceName, "HAL9000 PEB Session/Token Helper", ServiceInstaller.FormatBinaryPath(helperExe), "LocalSystem"));

    ProgramDataProvisioner.RegisterEventLogSource();
    SecurityIdentifier coreServiceSid = new NTAccount("NT SERVICE", CoreServiceName)
        .Translate(typeof(SecurityIdentifier)) as SecurityIdentifier
        ?? throw new InvalidOperationException($"Could not resolve the SID for NT SERVICE\\{CoreServiceName}.");
    ProgramDataProvisioner.ProvisionDirectory(coreServiceSid);
    ReleaseImageProvisioner.GrantCoreServiceReadExecute(installDirectory, options.AllowedUserSid!, coreServiceSid);

    // Registration/recovery failures leave the original config untouched. Protect backup and
    // replacement files before writing any bytes; start only after all configuration succeeds.
    ConfigDeployer.Commit(configPath, prepared,
        path => ProgramDataProvisioner.ProtectConfigFile(path, coreServiceSid, options.AllowedUserSid!));
    services.StartServices(HelperServiceName, CoreServiceName);
    WindowsAppLifecycle.Register(installDirectory, ReleaseImageProvisioner.GetExecutingProductVersion());
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[installer] Installation failed: {ex.Message}");
    Console.Error.WriteLine("[installer] No automatic rollback was attempted. Configuration backups and audit data were retained.");
    services.ReportState(CoreServiceName, HelperServiceName);
    return 1;
}

Console.WriteLine();
Console.WriteLine("Installation complete. Verified services are Running (Helper started before Core).");

return 0;

static bool IsElevated()
{
    using WindowsIdentity identity = WindowsIdentity.GetCurrent();
    var principal = new WindowsPrincipal(identity);
    return principal.IsInRole(WindowsBuiltInRole.Administrator);
}
