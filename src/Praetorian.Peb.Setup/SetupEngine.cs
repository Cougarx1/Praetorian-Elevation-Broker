using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Installer;
using Microsoft.Win32;

namespace Praetorian.Peb.Setup;

internal sealed class SetupEngine
{
    internal string WorkDirectory { get; }
    internal string LogPath => Path.Combine(WorkDirectory, "setup.log");
    internal string Payload => Path.Combine(WorkDirectory, "payload");
    internal string Target => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB", SetupPolicy.Version);
    private string ConfigPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HAL9000PEB", "peb-config.json");
    private string Dotnet => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
    private readonly Action<string> _progress;
    private SetupManifest? _manifest;
    private bool _existing;
    internal bool InstallationCompleted { get; private set; }
    internal CertificateDetails? RootDetails { get; private set; }
    internal CertificateDetails? IssuerDetails { get; private set; }
    internal string TrustStatus { get; private set; } = "Not yet checked.";
    internal string FailureStage { get; set; } = "preflight";

    internal string RecordFailure(Exception error)
    {
        string message = SetupFailure.Describe(FailureStage, error);
        try { Report(message); }
        catch (Exception logError) when (logError is IOException or UnauthorizedAccessException)
        {
            return message + "\nThe setup log could not be updated. Retain this displayed error.";
        }
        return message;
    }

    internal SetupEngine(Action<string> progress)
    {
        if (RuntimeInformation.OSArchitecture != Architecture.X64 || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
            throw SetupFailure.Refuse("This setup supports Windows 11 x64. Other editions/platforms require a separately validated release.");
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw SetupFailure.Refuse("Administrator authorization is required. Run setup normally and approve Windows UAC.");
        _progress = progress;
        string parent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PraetorianPEBSetup");
        RequireNoReparse(parent);
        ProtectDirectory(parent);
        WorkDirectory = Path.Combine(parent, Guid.NewGuid().ToString("N"));
        ProtectDirectory(WorkDirectory);
        Report("Preparing Praetorian PEB " + SetupPolicy.Version + ". No production services have been changed.");
    }

    internal void Report(string message)
    {
        File.AppendAllText(LogPath, DateTimeOffset.UtcNow.ToString("o") + " " + message + Environment.NewLine);
        _progress(message);
    }

    internal async Task<PreflightResult> InspectAsync(OperatorAccount account)
    {
        FailureStage = "preflight";
        RequireNoReparse(Target);
        FailureStage = "bundle inspection";
        if (_manifest is null) ExtractBundle();
        FailureStage = "existing installation and trust inspection";
        TrustStatus = "Not yet authenticated. No trust changes authorized.";
        using var includedRoot = LoadPublicCertificate(SetupPolicy.RootFile, SetupPolicy.RootHash);
        using var includedIssuer = LoadPublicCertificate(SetupPolicy.IssuerFile, SetupPolicy.IssuerHash);
        RootDetails = TrustReference.Describe(includedRoot, SetupPolicy.RootHash, TrustReference.RootName, "Local Machine — Trusted Root Certification Authorities (Root)");
        IssuerDetails = TrustReference.Describe(includedIssuer, SetupPolicy.IssuerHash, TrustReference.IssuerName, "Local Machine — Intermediate Certification Authorities (CA)");
        TransitionResult transition = null!;
        bool trust = InspectBeforeTrust(stage => FailureStage = stage,
            () =>
            {
                _ = PublisherPolicy.Production();
                _ = AuthenticodeVerifier.VerifyWithPinnedHierarchy(Environment.ProcessPath!, SetupPolicy.Signer, SetupPolicy.Publisher,
                    includedRoot, SetupPolicy.RootHash, includedIssuer, SetupPolicy.IssuerHash);
            },
            () => { _ = ReleasePackage.VerifyPreTrust(Payload); },
            () => { transition = PublisherTransition.Inspect(account.Sid); },
            () => CertificatePresent(StoreName.Root, SetupPolicy.RootFile),
            () => CertificatePresent(StoreName.CertificateAuthority, SetupPolicy.IssuerFile));
        FailureStage = "independent trust authentication";
        if (trust)
        {
            await TrustReference.VerifyAsync();
            TrustStatus = "Verified automatically against the official Praetorian HTTPS reference. Review the certificates and authorize trust to continue.";
        }
        else TrustStatus = "Praetorian trust is already established. Exact certificate identities verified; no certificate-store changes are needed.";
        Report(TrustStatus);
        FailureStage = "existing installation inspection";
        ServiceState[] services = ReadServices();
        string? installedVersion = transition.PreviousVersion;
        _existing = installedVersion is not null;
        string? existingSid = _existing ? account.Sid : null;
        if (installedVersion == SetupPolicy.Version)
        {
            if (trust)
            {
                FailureStage = "private certificate trust";
                throw SetupFailure.Refuse($"PEB v{installedVersion} is installed, but its required certificate trust is missing. No trust or service changes were made.");
            }
            FailureStage = "installed-state verification";
            await VerifyInstalledAsync(account, null, File.ReadAllText(ConfigPath));
            return new("Already installed; no changes made.", false, false, existingSid, false, true,
                installedVersion, string.Join("\n", services.Select(s => s.Name + ": " + s.State)));
        }
        if (Directory.Exists(Target))
            throw SetupFailure.Refuse($"The {SetupPolicy.Version} installation directory already exists without a verified matching installation. Inspect the prior result; setup will not overwrite it.");
        // The existing installation engine owns configuration validation and reconciliation.
        FailureStage = "production configuration validation";
        ConfigDeployer.PrepareTransition(transition, ConfigPath, Path.Combine(Payload, "peb-config.template.json"),
            Path.Combine(Target, "Hal9000.Peb.ClaudeCodeBridge.exe"), SetupPolicy.Signer, SetupPolicy.Publisher, account.Sid, SetupPolicy.Version + ".0");
        FailureStage = "resource and runtime inspection";
        long required = (_manifest!.Files.Sum(f => f.Bytes) * 2) + 1024L * 1024 * 1024;
        if (new DriveInfo(Path.GetPathRoot(Target)!).AvailableFreeSpace < required)
            throw SetupFailure.Refuse("Insufficient free space: setup requires payload space plus 1 GiB for installation and prerequisite staging.");
        bool needsRuntime = !await RuntimesPresentAsync();
        Report($"Preflight complete: {(_existing ? "supported upgrade" : "fresh installation")}; runtime {(needsRuntime ? "installation needed" : "already present")}; private trust {(trust ? "authorization needed" : "already present")}.");
        return new(_existing ? "Upgrade existing PEB, preserving configuration, approval key and audit history." : "Install PEB for the selected operator.", needsRuntime, trust, existingSid, trust, false, installedVersion);
    }

    // Production and offscreen regressions share this read-only sequence and its failure stages.
    // Tests supply refusing callbacks, never certificates, stores or an elevated SetupEngine.
    internal static bool InspectBeforeTrust(Action<string> stage, Action verifySetup, Action verifyPayload,
        Action inspectTransition, Func<bool> rootPresent, Func<bool> issuerPresent)
    {
        stage("existing installation and trust inspection");
        verifySetup();
        verifyPayload();
        // Authenticate the transition before deciding whether machine trust needs changing.
        stage("existing installation inspection");
        inspectTransition();
        stage("existing installation and trust inspection");
        // Inspect both stores even if the root is missing, so issuer conflicts cannot be skipped.
        bool root = rootPresent();
        bool issuer = issuerPresent();
        return !root || !issuer;
    }

    internal async Task<string> InstallAsync(OperatorAccount account, bool setupHashVerified, bool operatorConsent,
        bool trustConsent)
    {
        InstallationCompleted = false;
        FailureStage = "authorization";
        SetupPolicy.RequireSetupHashVerification(setupHashVerified);
        PreflightResult preflight = await InspectAsync(account); // Never rely on stale UI observations.
        FailureStage = "authorization";
        // Entered by Install PEB / Upgrade PEB. The click requests PEB and its required runtime;
        // hash, operator and applicable private-trust acknowledgments remain independent guards.
        SetupPolicy.RequireAuthorizations(preflight, setupHashVerified, operatorConsent, trustConsent);
        if (preflight.NeedsTrust)
        {
            FailureStage = "private certificate trust";
            using var root = LoadPublicCertificate(SetupPolicy.RootFile, SetupPolicy.RootHash);
            using var issuer = LoadPublicCertificate(SetupPolicy.IssuerFile, SetupPolicy.IssuerHash);
            using var leaf = ReadSetupSigner();
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(root);
            chain.ChainPolicy.ExtraStore.Add(issuer);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));
            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(20);
            if (!chain.Build(leaf) || chain.ChainElements.Count != 3 || chain.ChainElements[1].Certificate.Thumbprint != issuer.Thumbprint || chain.ChainElements[2].Certificate.Thumbprint != root.Thumbprint)
                throw SetupFailure.Refuse("The pinned Praetorian chain or revocation check failed. Check certificate validity/network access or contact your administrator; no trust was installed.");
            AddCertificate(StoreName.CertificateAuthority, issuer);
            AddCertificate(StoreName.Root, root);
            Report("Explicitly authorized public Praetorian certificates added to LocalMachine CA/Root. No enterprise policy was changed.");
        }
        FailureStage = "authenticated payload verification";
        RequireSetupSignature();
        ReleasePackage.VerifySystemTrust(Payload);
        if (preflight.NeedsRuntime)
        {
            FailureStage = "Microsoft runtime installation";
            string runtime = Path.Combine(WorkDirectory, "windowsdesktop-runtime-win-x64.exe");
            var signer = AuthenticodeVerifier.Verify(runtime);
            if (signer.Publisher != ".NET") throw SetupFailure.Refuse("Bundled dependency has an unexpected Microsoft signer.");
            Report("Installing the bundled Microsoft .NET 10 Desktop Runtime (includes Core runtime).");
            int exit = await RunAsync(runtime, ["/install", "/quiet", "/norestart", "/log", Path.Combine(WorkDirectory, "runtime.log")]);
            SetupPolicy.RequireDependencySuccess(exit);
            if (SetupPolicy.RebootRequired(exit))
                return "Windows restart required by the runtime installer. PEB installation has not started. Restart Windows, then run setup again. Existing PEB state was preserved.";
            if (!await RuntimesPresentAsync()) throw SetupFailure.Refuse("Runtime installer completed, but required x64 .NET 10 frameworks remain unavailable. Review runtime.log.");
        }
        FailureStage = "protected-state preflight";
        var before = _existing ? CaptureProtectedState() : null;
        if (_existing) await RunRequiredAsync(ExistingCorePath(), ["--verify-audit"]);
        var expectedConfig = ConfigDeployer.PrepareTransition(PublisherTransition.Inspect(account.Sid), ConfigPath, Path.Combine(Payload, "peb-config.template.json"),
            Path.Combine(Target, "Hal9000.Peb.ClaudeCodeBridge.exe"), SetupPolicy.Signer, SetupPolicy.Publisher, account.Sid, SetupPolicy.Version + ".0");
        FailureStage = "PEB production installation";
        Report("Installing PEB. The production installer controls service transitions and preserves protected state.");
        int installerExit = await RunAsync(Path.Combine(Payload, "Hal9000.Peb.Installer.exe"), SetupPolicy.InstallerArguments(account.Sid));
        if (installerExit != 0)
        {
            Report("Actual services: " + JsonSerializer.Serialize(ReadServices(), SetupPolicy.Json));
            throw SetupFailure.Refuse($"PEB installer failed (exit {installerExit}). No automatic rollback is claimed. Preserve the log; inspect the installed-copy repair guidance before retrying.");
        }
        FailureStage = "installed-state verification";
        await VerifyInstalledAsync(account, before, expectedConfig.Json);
        InstallationCompleted = true;
        return SetupPresentation.Completed(account);
    }

    private async Task VerifyInstalledAsync(OperatorAccount account, ProtectedSnapshot? before, string expectedConfig)
    {
        Report("Verifying installed release, services, registration and protected state.");
        await RunRequiredAsync(Path.Combine(Target, "Hal9000.Peb.Installer.exe"), ["--verify-release"]);
        try { WindowsAppLifecycle.RequireRegistration(Target, SetupPolicy.Version); }
        catch (InvalidOperationException) { throw SetupFailure.Refuse("Installed Apps registration is missing or does not match this installed version. No automatic repair is offered; preserve the installation and inspect setup.log."); }
        foreach (string component in new[] { "Core", "Helper" })
        {
            ServiceState service = ReadServices().Single(s => s.Name == "HAL9000PEB." + component);
            if (service.State != "Running" || service.Start != 2 || service.Path != '"' + Path.Combine(Target, $"Hal9000.Peb.{component}.exe") + '"' ||
                service.Account != (component == "Core" ? "NT SERVICE\\HAL9000PEB.Core" : "LocalSystem"))
                throw SetupFailure.Refuse("Installed service verification failed: " + service.Name);
        }
        if (!new DirectoryInfo(Target).GetAccessControl().AreAccessRulesProtected || !new FileInfo(ConfigPath).GetAccessControl().AreAccessRulesProtected)
            throw SetupFailure.Refuse("Installed image/configuration ACL protection is missing.");
        var config = ReadConfig();
        if (!JsonNode.DeepEquals(JsonNode.Parse(expectedConfig), JsonNode.Parse(File.ReadAllText(ConfigPath))))
            throw SetupFailure.Refuse("Installed configuration differs from the validated preserving update.");
        var client = config.Clients.Single(c => c.ClientId.Equals("claude-code-bridge", StringComparison.OrdinalIgnoreCase));
        if (client.AllowedUserSid != account.Sid || client.SigningCertThumbprint != SetupPolicy.Signer || client.Publisher != SetupPolicy.Publisher ||
            client.ExecutablePath != Path.Combine(Target, "Hal9000.Peb.ClaudeCodeBridge.exe") || client.MinVersion != SetupPolicy.Version + ".0")
            throw SetupFailure.Refuse("Installed operator/signed-client registration mismatch.");
        string key = Path.Combine(Path.GetDirectoryName(ConfigPath)!, "keys", "approval-signing-key.dpapi");
        if (!File.Exists(key) || new FileInfo(key).Length == 0 || !new DirectoryInfo(Path.GetDirectoryName(key)!).GetAccessControl().AreAccessRulesProtected)
            throw SetupFailure.Refuse("Protected approval-signing identity is not initialized.");
        var permitted = new HashSet<string>(StringComparer.Ordinal)
        {
            "S-1-5-18", "S-1-5-32-544",
            ((SecurityIdentifier)new NTAccount(@"NT SERVICE\HAL9000PEB.Core").Translate(typeof(SecurityIdentifier))).Value
        };
        foreach (FileSystemAccessRule rule in new FileInfo(key).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow && !permitted.Contains(rule.IdentityReference.Value))
                throw SetupFailure.Refuse("Approval-signing key has access outside Core, SYSTEM and Administrators.");
        if (before is not null)
        {
            if (SetupPolicy.Hash(key) != before.KeyHash) throw SetupFailure.Refuse("Approval-signing key preservation failed.");
            foreach (var audit in before.AuditFiles)
                if (PrefixHash(audit.Path, audit.Bytes) != audit.Sha256) throw SetupFailure.Refuse("Historical audit preservation failed.");
        }
        await RunRequiredAsync(Path.Combine(Target, "Hal9000.Peb.Core.exe"), ["--verify-audit"]);
        await SetupPolicy.WaitForHealthyDiagnosticsAsync(
            () => RunCaptureAsync(Path.Combine(Target, "Hal9000.Peb.Core.exe"), ["--status"]),
            Report, () => Task.Delay(1000));
        Report("PASS: installed release and production configuration verified; both services Running; protected identity present" + (before is null ? "." : "; existing key and audit bytes preserved."));
    }

    private void ExtractBundle()
    {
        Assembly assembly = typeof(SetupEngine).Assembly;
        using var metadata = assembly.GetManifestResourceStream("PEB.Setup.Manifest.json") ?? throw SetupFailure.Refuse("This is a developer build without a signed production bundle. Obtain the authorized setup executable.");
        var manifest = JsonSerializer.Deserialize<SetupManifest>(metadata, SetupPolicy.Json) ?? throw SetupFailure.Refuse("Missing setup metadata.");
        if (manifest.Version != SetupPolicy.Version || manifest.SourceCommit.Length != 40 || !manifest.SourceCommit.All(Uri.IsHexDigit)) throw SetupFailure.Refuse("Unexpected setup release identity.");
        string zip = Path.Combine(WorkDirectory, "bundle.zip");
        using (var input = assembly.GetManifestResourceStream("PEB.Setup.Bundle.zip") ?? throw SetupFailure.Refuse("Missing setup bundle."))
        using (var output = new FileStream(zip, FileMode.CreateNew)) input.CopyTo(output);
        BundleReader.Extract(zip, manifest, WorkDirectory);
        SetupPolicy.RequireNotices(manifest);
        using var root = LoadPublicCertificate(SetupPolicy.RootFile, SetupPolicy.RootHash);
        using var issuer = LoadPublicCertificate(SetupPolicy.IssuerFile, SetupPolicy.IssuerHash);
        using var release = JsonDocument.Parse(File.ReadAllText(Path.Combine(Payload, "release-manifest.sha256.json")));
        if (release.RootElement.GetProperty("sourceCommit").GetString() != manifest.SourceCommit || release.RootElement.GetProperty("packageVersion").GetString() != SetupPolicy.Version)
            throw SetupFailure.Refuse("Bundled production release does not match setup identity.");
        _manifest = manifest;
    }

    private static void RequireSetupSignature()
    {
        _ = AuthenticodeVerifier.Verify(Environment.ProcessPath!, SetupPolicy.Signer, SetupPolicy.Publisher);
    }
    private static X509Certificate2 ReadSetupSigner()
    {
        // X509CertificateLoader does not extract a certificate from a signed PE image.
        // This extracts identity only; WinVerifyTrust remains the signature policy boundary.
#pragma warning disable SYSLIB0057
        using var certificate = X509Certificate.CreateFromSignedFile(Environment.ProcessPath!);
#pragma warning restore SYSLIB0057
        return X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
    }
    private X509Certificate2 LoadPublicCertificate(string name, string hash)
    {
        string path = Path.Combine(WorkDirectory, name);
        if (SetupPolicy.Hash(path) != hash) throw SetupFailure.Refuse("Bundled public certificate fingerprint mismatch.");
        var cert = X509CertificateLoader.LoadCertificateFromFile(path);
        if (cert.HasPrivateKey) throw SetupFailure.Refuse("Private key material is prohibited in setup.");
        return cert;
    }
    private bool CertificatePresent(StoreName storeName, string file)
    {
        using var expected = LoadPublicCertificate(file, file == SetupPolicy.RootFile ? SetupPolicy.RootHash : SetupPolicy.IssuerHash);
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        return TrustReference.IsPresentWithoutConflict(store.Certificates.Cast<X509Certificate2>(), expected);
    }
    private static void AddCertificate(StoreName name, X509Certificate2 cert)
    {
        using var store = new X509Store(name, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
        if (!TrustReference.IsPresentWithoutConflict(store.Certificates.Cast<X509Certificate2>(), cert)) store.Add(cert);
    }
    private async Task<bool> RuntimesPresentAsync()
    {
        if (!File.Exists(Dotnet)) return false;
        string output = await RunCaptureAsync(Dotnet, ["--list-runtimes"]);
        return SetupPolicy.HasRuntime(output, "Microsoft.NETCore.App") && SetupPolicy.HasRuntime(output, "Microsoft.WindowsDesktop.App");
    }
    private static PebConfig ReadConfigFile(string path) => JsonSerializer.Deserialize<PebConfig>(File.ReadAllText(path),
        new JsonSerializerOptions(PebJson.Options) { RespectNullableAnnotations = true }) ?? throw SetupFailure.Refuse("Missing production configuration.");
    private PebConfig ReadConfig() { var config = ReadConfigFile(ConfigPath); ProductionConfigValidator.ValidateOrThrow(config); return config; }
    private string ExistingCorePath() => ReadServices().Single(s => s.Name == "HAL9000PEB.Core").Path.Trim('"');
    internal static ServiceState[] ReadServices()
    {
        var list = new List<ServiceState>();
        foreach (string name in new[] { "HAL9000PEB.Core", "HAL9000PEB.Helper" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
            if (key is null) continue;
            using var service = new ServiceController(name);
            list.Add(new(name, (string?)key.GetValue("ImagePath") ?? "", (string?)key.GetValue("ObjectName") ?? "", (int?)key.GetValue("Start") ?? -1, service.Status.ToString()));
        }
        return list.ToArray();
    }
    private ProtectedSnapshot CaptureProtectedState()
    {
        string key = Path.Combine(Path.GetDirectoryName(ConfigPath)!, "keys", "approval-signing-key.dpapi");
        var files = Directory.GetFiles(ReadConfig().AuditDirectory, "*.jsonl").Select(path =>
        {
            long length = new FileInfo(path).Length;
            return new BundleFile(path, length, PrefixHash(path, length));
        }).ToArray();
        return new(SetupPolicy.Hash(key), files);
    }
    private sealed record ProtectedSnapshot(string KeyHash, BundleFile[] AuditFiles);
    private static string PrefixHash(string path, long length)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[65536];
        while (length > 0) { int read = file.Read(buffer, 0, (int)Math.Min(length, buffer.Length)); if (read == 0) throw SetupFailure.Refuse("Audit file was truncated."); hash.AppendData(buffer, 0, read); length -= read; }
        return Convert.ToHexString(hash.GetHashAndReset());
    }
    private async Task<string> RunCaptureAsync(string exe, string[] args)
    {
        var (exit, output) = await ProcessAsync(exe, args);
        if (exit != 0) throw SetupFailure.Refuse($"{Path.GetFileName(exe)} failed (exit {exit}). Review setup.log.");
        return output;
    }
    private async Task RunRequiredAsync(string exe, string[] args) { _ = await RunCaptureAsync(exe, args); }
    private async Task<int> RunAsync(string exe, string[] args) { var (exit, _) = await ProcessAsync(exe, args); return exit; }
    private async Task<(int Exit, string Output)> ProcessAsync(string exe, string[] args)
    {
        var start = new ProcessStartInfo(exe) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        foreach (string arg in args) start.ArgumentList.Add(arg);
        start.Environment["PATH"] = Path.GetDirectoryName(Dotnet) + ";" + Environment.GetEnvironmentVariable("PATH");
        using var process = Process.Start(start) ?? throw SetupFailure.Refuse("Could not launch " + Path.GetFileName(exe));
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(), stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(); // Do not kill a dependency/installer while it may be committing system changes.
        string output = await stdout + await stderr;
        // Do not retain arbitrary child output: it can contain configuration/input values.
        File.AppendAllText(LogPath, SetupFailure.ChildResult(Path.GetFileName(exe), process.ExitCode, output) + "\n");
        return (process.ExitCode, output);
    }
    private static void ProtectDirectory(string path)
    {
        var acl = new DirectorySecurity(); acl.SetAccessRuleProtection(true, false);
        foreach (var kind in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
            acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(kind, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).Create(acl);
        new DirectoryInfo(path).SetAccessControl(acl);
    }
    private static void RequireNoReparse(string path)
    {
        for (string? current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
            if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw SetupFailure.Refuse("Setup cannot use a redirected/reparse installation path.");
    }
}
