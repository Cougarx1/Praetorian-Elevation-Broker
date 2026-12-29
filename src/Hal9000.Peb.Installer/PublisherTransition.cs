using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Installer;

// No configurable environment/CLI override. Exact leaf authenticated in the approved v1.2.5 ceremony.
internal static class PublisherPolicy
{
    internal const string Version = "1.2.5";
    internal const string PredecessorPin = "E87EF92A5536300965B569816489AC8AFA571F55";
    internal const string PredecessorName = "Praetorian Systems PEB Code Signing 01";
    internal const string SuccessorPin = "E93868E599F24467A106AE9F5108CFB2BAB55D6E";
    internal const string SuccessorName = "Praetorian Systems";
    internal const string RootHash = "3CD65E699A9B59F4C811A31ECD6DF4C47DF41332F8316C94D0FB3ABA9E579BBE";
    internal const string IssuerHash = "112E9B0611951533151D92C41ADBF52D99CBBA593347D07459A9DD17D5640DD5";
    internal static bool SupportedPredecessor(string? version) => version is "1.1.3" or "1.1.4" or "1.1.5" or "1.2.0" or "1.2.1" or "1.2.2" or "1.2.3" or "1.2.4";
    internal static TransitionPolicy Production()
    {
        var policy = new TransitionPolicy(PredecessorPin, PredecessorName, SuccessorPin, SuccessorName);
        policy.RequireBound();
        return policy;
    }
}

internal sealed record TransitionPolicy(string OldPin, string OldPublisher, string NewPin, string NewPublisher)
{
    internal void RequireBound()
    {
        if (NewPin.Length != 40 || !NewPin.All(Uri.IsHexDigit) || OldPin.Length != 40 || !OldPin.All(Uri.IsHexDigit) ||
            OldPin.Equals(NewPin, StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(NewPublisher) || string.IsNullOrWhiteSpace(OldPublisher))
            throw new InvalidOperationException("Publisher migration is unavailable: the separately approved production successor identity has not been bound.");
    }
}

internal sealed record TransitionService(string Name, string Command, string Account, uint Start, string State);
internal sealed record TransitionResult(string? PreviousVersion, byte[]? OriginalConfig)
{
    internal bool AlreadyInstalled => PreviousVersion == PublisherPolicy.Version;
}

internal sealed class ClientMigrationRequiredException(string clientId) : InvalidOperationException(
    $"Client '{clientId}' requires separately approved migration/re-registration to the successor signer.")
{
    internal string ClientId { get; } = clientId;
    internal const string SafeReason = "An additional configured client is incompatible with the successor signer. Its separately approved migration/re-registration is required before upgrading. No trust or product state was changed.";
}

internal sealed class OperatorMismatchException(string registeredSid) : InvalidOperationException(SafeReason)
{
    // Canonical SID only; never pass arbitrary configuration text to the UI or retained log.
    internal string RegisteredSid { get; } = new System.Security.Principal.SecurityIdentifier(registeredSid).Value;
    internal const string SafeReason = "The selected Windows account does not match the registered PEB operator. Select that operator and check the installation again.";
}

/// <summary>Shared read-only gate; production always collects its own state and authenticates files.
/// Synthetic policies/delegates are used only by tests, never supplied by CLI/configuration.</summary>
internal static class PublisherTransition
{
    internal static TransitionResult Inspect(string selectedSid, bool preparedTarget = false)
    {
        TransitionPolicy policy = PublisherPolicy.Production();
        string config = Path.Combine(ProgramDataProvisioner.DataDirectory, "peb-config.json");
        WindowsAppLifecycle.RequireNoReparse(config);
        var services = new List<TransitionService>();
        foreach (string name in new[] { PebProtocol.CoreServiceName, PebProtocol.HelperServiceName })
        {
            var service = ServiceInstaller.ReadSnapshot(name);
            if (service is not null) services.Add(new(name, service.BinaryPath, service.Account, service.StartType, service.Status.ToString()));
        }
        byte[]? original = File.Exists(config) ? File.ReadAllBytes(config) : null;
        return Validate(policy, PublisherPolicy.Version, selectedSid, ReleaseImageProvisioner.ProductRoot,
            services.ToArray(), original, Directory.Exists(ProgramDataProvisioner.DataDirectory),
            !preparedTarget && Directory.Exists(Path.Combine(ReleaseImageProvisioner.ProductRoot, PublisherPolicy.Version)),
            (path, pin, publisher) =>
            {
                WindowsAppLifecycle.RequireNoReparse(path);
                _ = AuthenticodeVerifier.Verify(path, pin, publisher);
                return FileVersionInfo.GetVersionInfo(path).ProductVersion?.Split('+')[0]
                    ?? throw new InvalidOperationException("Authenticated executable has no product version.");
            }, directory =>
            {
                string installer = Path.Combine(directory, ReleaseManifestVerifier.InstallerName);
                WindowsAppLifecycle.RequireNoReparse(installer);
                // Hold the exact image against replacement while authenticating and invoking its read-only verifier.
                using var imageLock = new FileStream(installer, FileMode.Open, FileAccess.Read, FileShare.Read);
                string version = Path.GetFileName(directory);
                bool successor = version == PublisherPolicy.Version;
                _ = AuthenticodeVerifier.Verify(installer, successor ? policy.NewPin : policy.OldPin, successor ? policy.NewPublisher : policy.OldPublisher);
                if (FileVersionInfo.GetVersionInfo(installer).ProductVersion?.Split('+')[0] != version)
                    throw new InvalidOperationException("Installed Installer version differs from the services.");
                VerifyInstalledManifest(installer);
            });
    }

    internal static TransitionResult Validate(TransitionPolicy policy, string incomingVersion, string selectedSid, string productRoot,
        TransitionService[] services, byte[]? original, bool dataPresent, bool targetPresent,
        Func<string, string, string, string> authenticate, Action<string> verifyInstalledManifest)
    {
        policy.RequireBound();
        if (incomingVersion != PublisherPolicy.Version) throw new InvalidOperationException("Unauthorized incoming version or downgrade.");
        if (services.Length == 0)
        {
            if (original is not null || dataPresent || targetPresent)
                throw new InvalidOperationException("Residual PEB state is not a fresh installation; inspect recovery state before retrying.");
            return new(null, null);
        }
        if (services.Length != 2 || services.Select(s => s.Name).Distinct(StringComparer.Ordinal).Count() != 2 || original is null || !dataPresent)
            throw new InvalidOperationException("Partial PEB installation; both authenticated services and configuration are required.");
        string? installedVersion = null;
        foreach (var service in services)
        {
            string component = service.Name switch
            {
                PebProtocol.CoreServiceName => "Core", PebProtocol.HelperServiceName => "Helper",
                _ => throw new InvalidOperationException("Unexpected service identity.")
            };
            string path = service.Command.Trim('"');
            string version = Path.GetFileName(Path.GetDirectoryName(path)) ?? "";
            if (!PublisherPolicy.SupportedPredecessor(version) && version != PublisherPolicy.Version)
                throw new InvalidOperationException("Unsupported predecessor version or downgrade.");
            string expected = Path.Combine(productRoot, version, "Hal9000.Peb." + component + ".exe");
            if (!service.Command.Equals('"' + expected + '"', StringComparison.OrdinalIgnoreCase) ||
                !service.Account.Equals(component == "Core" ? @"NT SERVICE\HAL9000PEB.Core" : "LocalSystem", StringComparison.OrdinalIgnoreCase) ||
                service.Start != 2 || service.State != "Running" || (installedVersion is not null && installedVersion != version))
                throw new InvalidOperationException("Installed service path, account, start state or version relationship is unsupported.");
            bool current = version == PublisherPolicy.Version;
            if (authenticate(path, current ? policy.NewPin : policy.OldPin, current ? policy.NewPublisher : policy.OldPublisher) != version)
                throw new InvalidOperationException("Authenticated service version differs from its protected path.");
            installedVersion = version;
        }
        if (installedVersion != PublisherPolicy.Version && targetPresent)
            throw new InvalidOperationException("Target release directory already exists; automatic recovery is not authorized.");
        ReleaseManifestVerifier.RejectDuplicateProperties(original);
        PebConfig config = JsonSerializer.Deserialize<PebConfig>(original, new JsonSerializerOptions(PebJson.Options) { RespectNullableAnnotations = true })
            ?? throw new InvalidOperationException("Missing configuration.");
        ProductionConfigValidator.ValidateOrThrow(config);
        ClientRegistration managed = config.Clients.SingleOrDefault(c => c.ClientId.Equals("claude-code-bridge", StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException("Managed bridge registration is missing; it cannot be silently adopted during migration.");
        bool successor = installedVersion == PublisherPolicy.Version;
        string pin = successor ? policy.NewPin : policy.OldPin;
        string publisher = successor ? policy.NewPublisher : policy.OldPublisher;
        string bridge = Path.Combine(productRoot, installedVersion!, "Hal9000.Peb.ClaudeCodeBridge.exe");
        if (!managed.ExecutablePath.Equals(bridge, StringComparison.OrdinalIgnoreCase) ||
            !managed.SigningCertThumbprint.Equals(pin, StringComparison.OrdinalIgnoreCase) ||
            !managed.Publisher.Equals(publisher, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Managed bridge identity is incompatible with this transition.");
        if (managed.AllowedUserSid != selectedSid) throw new OperatorMismatchException(managed.AllowedUserSid
            ?? throw new InvalidOperationException("Managed bridge operator SID is missing."));
        if (authenticate(bridge, pin, publisher) != installedVersion || Version.Parse(managed.MinVersion) > new Version(installedVersion + ".0"))
            throw new InvalidOperationException("Managed bridge version restriction or executable is incompatible.");
        foreach (var client in config.Clients.Where(c => !ReferenceEquals(c, managed)))
        {
            // Disabled incompatible clients are refused too; do not preserve a dormant broken registration.
            if (!client.SigningCertThumbprint.Equals(policy.NewPin, StringComparison.OrdinalIgnoreCase) ||
                !client.Publisher.Equals(policy.NewPublisher, StringComparison.OrdinalIgnoreCase))
                throw new ClientMigrationRequiredException(client.ClientId);
            string version = authenticate(client.ExecutablePath, policy.NewPin, policy.NewPublisher);
            Version actual = Version.Parse(version);
            if (new Version(actual.Major, actual.Minor, Math.Max(0, actual.Build), Math.Max(0, actual.Revision)) < Version.Parse(client.MinVersion))
                throw new InvalidOperationException($"Client '{client.ClientId}' does not meet its retained minimum version.");
        }
        verifyInstalledManifest(Path.Combine(productRoot, installedVersion!));
        return new(installedVersion, original);
    }

    private static void VerifyInstalledManifest(string installer)
    {
        var start = new ProcessStartInfo(installer) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add("--verify-release");
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not verify installed release.");
        var output = process.StandardOutput.ReadToEndAsync(); var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(120_000)) throw new InvalidOperationException("Installed release verification did not complete; no installation was attempted.");
        Task.WhenAll(output, error).GetAwaiter().GetResult();
        if (process.ExitCode != 0) throw new InvalidOperationException("Installed release manifest verification failed; no installation was attempted.");
    }
}
