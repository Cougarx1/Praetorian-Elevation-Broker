using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Hal9000.Peb.Authenticode;
using System.ServiceProcess;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Installer;

/// <summary>
/// Phase 6 (design instruction: "do not partially install if prerequisites fail"). Every check
/// below is read-only — nothing here creates a service, writes a file, or registers anything.
/// <see cref="Program"/> runs <see cref="RunAll"/> BEFORE <c>ServiceInstaller.RegisterServices</c> is
/// ever called and aborts the entire install if any <see cref="PreflightCheck.Required"/> check
/// fails. Production signature and manifest verification run first and are always required.
/// </summary>
internal static class Preflight
{
    internal sealed record PreflightCheck(string Name, bool Passed, bool Required, string Detail);

    internal static List<PreflightCheck> RunAll(string releaseDirectory)
    {
        string coreExePath = ExeLocator.LocateCoreExe(releaseDirectory);
        string helperExePath = ExeLocator.LocateHelperExe(releaseDirectory);
        var checks = new List<PreflightCheck>
        {
            CheckReleaseSignatures(releaseDirectory),
            CheckAdminRights(),
            CheckDotnetRuntime(),
            CheckScmReachable(),
            CheckServiceAccountSidResolution(),
            CheckInstallPathAcl(coreExePath),
            CheckInstallPathAcl(helperExePath),
            CheckProgramDataWritable(),
            CheckEventLogAccessible(),
            CheckNamedPipeAclCapability()
        };

        return checks;
    }

    internal static void PrintAndEvaluate(List<PreflightCheck> checks, out bool canProceed)
    {
        Console.WriteLine("[installer] Preflight validation:");
        canProceed = true;

        foreach (var check in checks)
        {
            string tag = check.Passed ? "OK  " : check.Required ? "FAIL" : "WARN";
            Console.WriteLine($"  [{tag}] {check.Name}: {check.Detail}");

            if (!check.Passed && check.Required)
                canProceed = false;
        }

        Console.WriteLine();
        if (!canProceed)
        {
            Console.Error.WriteLine(
                "[installer] One or more REQUIRED preflight checks failed. Aborting before making " +
                "any changes — no service was registered, no file was written, nothing was ACLed. " +
                "Fix the issue(s) above and re-run.");
        }
    }

    // ── Individual checks ─────────────────────────────────────────────────────

    private static PreflightCheck CheckAdminRights()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        bool isAdmin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        return new PreflightCheck("Administrator rights", isAdmin, true,
            isAdmin ? "Running elevated." : "Not running elevated — re-launch from an Administrator prompt.");
    }

    /// <summary>
    /// Core/Helper/ApprovalUi are framework-dependent (no <c>RuntimeIdentifier</c>/
    /// <c>SelfContained</c> in any project) — the shared .NET runtime must already be on the
    /// target machine. Checked via <c>dotnet --list-runtimes</c> rather than probing the registry,
    /// since that is the same mechanism the OS host (<c>hostfxr</c>) itself uses to resolve a
    /// framework-dependent apphost at launch.
    /// </summary>
    private static PreflightCheck CheckDotnetRuntime()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName               = "dotnet",
                ArgumentList           = { "--list-runtimes" },
                UseShellExecute        = false,
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                CreateNoWindow         = true
            };

            using Process? process = Process.Start(psi);
            if (process is null)
                return new PreflightCheck(".NET runtime", false, true,
                    "Could not start 'dotnet --list-runtimes'.");

            string stdout = process.StandardOutput.ReadToEnd();
            process.WaitForExit(5000);

            bool hasNetCore = stdout.Contains("Microsoft.NETCore.App 10.", StringComparison.Ordinal);
            bool hasDesktop = stdout.Contains("Microsoft.WindowsDesktop.App 10.", StringComparison.Ordinal);

            if (hasNetCore && hasDesktop)
                return new PreflightCheck(".NET runtime", true, true,
                    "Microsoft.NETCore.App 10.x and Microsoft.WindowsDesktop.App 10.x are both present.");

            var missing = new List<string>();
            if (!hasNetCore) missing.Add("Microsoft.NETCore.App 10.x (required by Core/Helper)");
            if (!hasDesktop) missing.Add("Microsoft.WindowsDesktop.App 10.x (required by the WPF Approval UI, launched by the Helper)");

            return new PreflightCheck(".NET runtime", false, true,
                $"Missing: {string.Join("; ", missing)}. Install the matching .NET 10 runtime(s) first.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck(".NET runtime", false, true,
                $"Could not query installed runtimes: {ex.Message}");
        }
    }

    /// <summary>Confirms the Service Control Manager itself is reachable — distinct from whether
    /// any particular service exists yet (it doesn't; the installer is about to create it).</summary>
    private static PreflightCheck CheckScmReachable()
    {
        try
        {
            // Enumerating is a lightweight, read-only SCM round trip that works even with zero
            // PEB services registered yet.
            _ = ServiceController.GetServices();
            return new PreflightCheck("Service Control Manager", true, true, "Reachable.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("Service Control Manager", false, true,
                $"Could not query the SCM: {ex.Message}");
        }
    }

    /// <summary>
    /// Sanity-checks that virtual-account SID translation works at all in this environment
    /// (LSA reachable, well-known SIDs resolvable) using an account guaranteed to exist —
    /// <c>NT SERVICE\{CoreServiceName}</c> itself cannot be resolved until the service exists, so
    /// this checks the general mechanism rather than that specific not-yet-created account.
    /// <see cref="Program"/> performs the real, service-specific translation immediately after
    /// <c>ServiceInstaller.RegisterServices</c> succeeds — this check exists purely to fail BEFORE
    /// that point if the mechanism itself is broken (e.g. no LSA connectivity), consistent with
    /// "fail before making any changes" rather than after the service is already registered.
    /// </summary>
    private static PreflightCheck CheckServiceAccountSidResolution()
    {
        try
        {
            SecurityIdentifier sid = new NTAccount("NT AUTHORITY", "SYSTEM")
                .Translate(typeof(SecurityIdentifier)) as SecurityIdentifier
                ?? throw new InvalidOperationException("Translate returned null.");
            return new PreflightCheck("Account/SID resolution", true, true,
                $"LSA account translation is working (resolved NT AUTHORITY\\SYSTEM -> {sid.Value}).");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("Account/SID resolution", false, true,
                $"Could not translate a well-known account to a SID — the virtual service accounts " +
                $"this installer relies on will not resolve either: {ex.Message}");
        }
    }

    /// <summary>Confirms the installer's own process can read the target executable's ACL and
    /// that the executable actually exists where <see cref="ExeLocator"/> found it.</summary>
    private static PreflightCheck CheckInstallPathAcl(string exePath)
    {
        string name = Path.GetFileName(exePath);
        try
        {
            if (!File.Exists(exePath))
                return new PreflightCheck($"Install path ({name})", false, true,
                    $"'{exePath}' does not exist.");

            var info = new FileInfo(exePath);
            _ = info.GetAccessControl();
            return new PreflightCheck($"Install path ({name})", true, true,
                $"'{exePath}' exists and its ACL is readable.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck($"Install path ({name})", false, true,
                $"Could not read the ACL for '{exePath}': {ex.Message}");
        }
    }

    /// <summary>
    /// Read-only readiness check for the ProgramData target. Actual creation and ACL application
    /// remain a later fail-closed provisioning step.
    /// </summary>
    private static PreflightCheck CheckProgramDataWritable()
    {
        string dir = ProgramDataProvisioner.DataDirectory;
        try
        {
            string probe = Directory.Exists(dir)
                ? dir
                : Path.GetDirectoryName(dir)
                  ?? throw new InvalidOperationException("ProgramData target has no parent.");
            _ = new DirectoryInfo(probe).GetAccessControl();

            return new PreflightCheck("%ProgramData%\\HAL9000PEB", true, true,
                $"ACL is readable at '{probe}'; elevated provisioning will create/protect '{dir}'.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("%ProgramData%\\HAL9000PEB", false, true,
                $"Could not inspect ACL readiness for '{dir}': {ex.Message}");
        }
    }

    private static PreflightCheck CheckEventLogAccessible()
    {
        try
        {
            _ = EventLog.SourceExists(PebProtocol.EventLogSource);
            return new PreflightCheck("Event Log", true, true,
                "The Event Log source table is queryable from this process.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("Event Log", false, true,
                $"Could not query the Event Log: {ex.Message}");
        }
    }

    /// <summary>
    /// Smoke-tests that a restrictive named-pipe DACL (the same well-known SIDs Core, Helper, and
    /// the admin pipe all rely on — Interactive, BuiltinAdministrators, LocalSystem, self) can
    /// actually be constructed and applied in this environment, by creating and immediately
    /// destroying a throwaway pipe instance. Cheaper to fail here than after both services report
    /// "running" but nothing can actually connect.
    /// </summary>
    private static PreflightCheck CheckNamedPipeAclCapability()
    {
        const string probeName = "HAL9000.PEB.PreflightProbe";
        try
        {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new PipeAccessRule(
                interactive, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));

            SecurityIdentifier self = WindowsIdentity.GetCurrent().User
                ?? throw new InvalidOperationException("Could not resolve the current process SID.");
            security.AddAccessRule(new PipeAccessRule(
                self, PipeAccessRights.FullControl, AccessControlType.Allow));

            using NamedPipeServerStream probe = NamedPipeServerStreamAcl.Create(
                probeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
                inBufferSize: 0, outBufferSize: 0, pipeSecurity: security);

            return new PreflightCheck("Named pipe ACL", true, true,
                "A restrictively-ACLed named pipe was created and torn down successfully.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("Named pipe ACL", false, true,
                $"Could not create an ACLed named pipe: {ex.Message}");
        }
    }

    /// <summary>
    /// Production release files must all have valid Authenticode signatures from one signer.
    /// </summary>
    private static PreflightCheck CheckReleaseSignatures(string releaseDirectory)
    {
        try
        {
            string[] required =
            [
                "Hal9000.Peb.Core.exe", "Hal9000.Peb.Helper.exe", "Hal9000.Peb.ApprovalUi.exe",
                "Hal9000.Peb.ClaudeCodeBridge.exe", "Hal9000.Peb.SecureOperations.exe",
                "Hal9000.Peb.Installer.exe", "Hal9000.Peb.Authenticode.dll",
                "Hal9000.Peb.Client.dll", "Hal9000.Peb.Contracts.dll"
            ];
            string installerPath = Path.Combine(releaseDirectory, ReleaseManifestVerifier.InstallerName);
            AuthenticodeIdentity installerIdentity = AuthenticodeVerifier.Verify(installerPath);
            foreach (string name in required)
            {
                string path = Path.Combine(releaseDirectory, name);
                _ = AuthenticodeVerifier.Verify(
                    path, installerIdentity.Thumbprint, installerIdentity.Publisher);
            }
            ReleaseManifestVerifier.Verify(
                releaseDirectory, ReleaseImageProvisioner.GetExecutingProductVersion());

            string[] allPortableExecutables = SafeReleaseTree.EnumerateFiles(releaseDirectory)
                .Where(path => path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                               path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                .ToArray();
            foreach (string path in allPortableExecutables)
                _ = AuthenticodeVerifier.Verify(path);

            if (File.Exists(Path.Combine(releaseDirectory, "Hal9000.Peb.DemoClient.exe")))
                throw new InvalidOperationException("Development DemoClient is present in a production release.");

            return new PreflightCheck("Authenticode release identity", true, true,
                $"Installer-bound SHA-256 manifest and {required.Length} first-party files validate under signer " +
                $"{installerIdentity.Thumbprint}; " +
                $"all {allPortableExecutables.Length} executable files have trusted signatures.");
        }
        catch (Exception ex)
        {
            return new PreflightCheck("Authenticode release identity", false, true, ex.Message);
        }
    }
}
