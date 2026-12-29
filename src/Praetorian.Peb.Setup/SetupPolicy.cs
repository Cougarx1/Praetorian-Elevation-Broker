using System.Security.Cryptography;
using System.Text.Json;

namespace Praetorian.Peb.Setup;

internal static class SetupPolicy
{
    internal const string Version = "1.2.5";
    internal static IReadOnlyList<string> ComponentNotices { get; } =
    [
        "DOTNET-WINDOWSDESKTOP-LICENSE.txt", "DOTNET-CORE-LICENSE.txt", "DOTNET-DEPENDENCY-LICENSE.txt",
        "DOTNET-WINDOWS-LICENSE-INFORMATION.md", "DOTNET-LIBRARY-LICENSE.txt", "WINDOWS-SDK-LICENSE.txt",
        "DOTNET-THIRD-PARTY-NOTICES.txt", "DOTNET-DEPENDENCY-THIRD-PARTY-NOTICES.txt"
    ];

    internal static void RequireNotices(SetupManifest manifest)
    {
        // BundleReader verifies the signed inventory and every file's exact bytes.
        foreach (string name in ComponentNotices)
            if (!manifest.Files.Any(file => file.Path == name && file.Bytes > 0))
                throw SetupFailure.Refuse("Required component notices are missing or empty. Obtain the complete authorized setup.");
    }

    internal static bool IsSupportedUpgrade(string? version) => version is "1.1.3" or "1.1.4" or "1.1.5" or "1.2.0" or "1.2.1" or "1.2.2" or "1.2.3" or "1.2.4";
    internal const string Signer = Hal9000.Peb.Installer.PublisherPolicy.SuccessorPin;
    internal const string Publisher = Hal9000.Peb.Installer.PublisherPolicy.SuccessorName;
    // Public certificate bytes authenticated in the accepted private-PKI release evidence.
    internal const string RootHash = "3CD65E699A9B59F4C811A31ECD6DF4C47DF41332F8316C94D0FB3ABA9E579BBE";
    internal const string IssuerHash = "112E9B0611951533151D92C41ADBF52D99CBBA593347D07459A9DD17D5640DD5";
    internal const string RootFile = "praetorian-systems-code-signing-root-ca-01.cer";
    internal const string IssuerFile = "praetorian-systems-code-signing-issuing-ca-01.cer";
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    internal static string Hash(string path) { using var file = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(file)); }
    internal static void RequireAuthorizations(PreflightResult preflight, bool setupHashVerified, bool operatorConsent,
        bool trustConsent)
    {
        RequireSetupHashVerification(setupHashVerified);
        if (preflight.AlreadyInstalled) throw SetupFailure.Refuse("This version is already installed. No overwrite or automatic repair is supported.");
        if (!operatorConsent) throw SetupFailure.Refuse("The intended Windows operator must be explicitly confirmed.");
        if (preflight.NeedsTrust && (!trustConsent || !preflight.TrustReferenceVerified))
            throw SetupFailure.Refuse("New private trust requires successful official HTTPS reference verification and explicit authorization. No certificate was installed.");
    }
    internal static void RequireSetupHashVerification(bool verified)
    {
        if (!verified) throw SetupFailure.Refuse("Before first execution, independently verify the setup executable SHA-256 against authenticated Praetorian release metadata. Close setup if this was not done.");
    }
    internal static bool HasRuntime(string output, string framework) => output.Split('\n').Any(line =>
    {
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3 && parts[0] == framework && System.Version.TryParse(parts[1], out var version) && version.Major == 10;
    });
    internal static bool RebootRequired(int exitCode) => exitCode is 1641 or 3010;
    internal static void RequireDependencySuccess(int exitCode)
    {
        if (exitCode != 0 && !RebootRequired(exitCode))
            throw SetupFailure.Refuse($"Microsoft runtime installation failed (exit {exitCode}). See the setup log; no PEB installation was attempted.");
    }
    internal static string SafeRelativePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Contains(':') || path.Contains('\\') || path.StartsWith('/') ||
            path.Split('/').Any(part => part is "" or "." or ".."))
            throw SetupFailure.Refuse("Unsafe bundled file path.");
        return path;
    }
    internal static string[] InstallerArguments(string sid) => ["--production", "--require-signed", "--allowed-user-sid", sid];
    internal static string RequireSupportedServices(ServiceState[] services, string productRoot)
    {
        if (services.Length != 2 || services.Select(s => s.Name).Distinct(StringComparer.Ordinal).Count() != 2)
            throw SetupFailure.Refuse("Incomplete PEB installation: both Core and Helper services are required. No services were changed.");
        string? installedVersion = null;
        foreach (var service in services)
        {
            string component = service.Name switch { "HAL9000PEB.Core" => "Core", "HAL9000PEB.Helper" => "Helper", _ => throw SetupFailure.Refuse("Unexpected PEB service identity.") };
            string path = service.Path.Trim('"');
            string? version = Path.GetFileName(Path.GetDirectoryName(path));
            if (version != Version && !IsSupportedUpgrade(version))
                throw SetupFailure.Refuse($"Unsupported installed PEB version: {version}. No services were changed.");
            if (installedVersion is not null && installedVersion != version)
                throw SetupFailure.Refuse("Core and Helper use different installed versions. No services were changed.");
            installedVersion = version;
            string expected = Path.Combine(productRoot, version!, $"Hal9000.Peb.{component}.exe");
            if (!service.Path.Equals('"' + expected + '"', StringComparison.OrdinalIgnoreCase))
                throw SetupFailure.Refuse($"{service.Name} has an unexpected executable path or quoting. No services were changed.");
            if (service.Account != (component == "Core" ? "NT SERVICE\\HAL9000PEB.Core" : "LocalSystem"))
                throw SetupFailure.Refuse($"{service.Name} has an unexpected service account. No services were changed.");
            if (service.Start != 2) throw SetupFailure.Refuse($"{service.Name} is not configured for Automatic start. No services were changed.");
            if (service.State != "Running") throw SetupFailure.Refuse($"PEB v{version} is installed, but {service.Name} is {service.State}. No services were changed; automatic repair is not offered.");
        }
        return installedVersion!;
    }
    internal static void RequireHealthyDiagnostics(string status)
    {
        string[] lines = status.Split('\n');
        foreach (string prefix in new[] { "Client pipe", "Control pipe", "Admin pipe" })
            if (!lines.Any(line => line.StartsWith(prefix, StringComparison.Ordinal) && !line.Contains("NOT", StringComparison.Ordinal)))
                throw SetupFailure.Refuse("Installed service diagnostics failed: " + prefix + ". Review setup.log.");
        if (!lines.Any(line => line.StartsWith("Core version:", StringComparison.Ordinal) && line.TrimEnd().EndsWith(Version + ".0", StringComparison.Ordinal)))
            throw SetupFailure.Refuse("Installed diagnostic version does not match setup.");
    }
    internal static async Task WaitForHealthyDiagnosticsAsync(Func<Task<string>> readStatus, Action<string> report,
        Func<Task> waitForNextSample)
    {
        // SCM Running precedes Core's client-pipe initialization. Retry only that exact
        // startup state, never installation, service mutation, or another failed check.
        for (int retry = 0; ; retry++)
        {
            string status = await readStatus();
            report(status);
            if (retry < 30 && IsClientPipeStarting(status))
            {
                report("Waiting for the installed Core client pipe (read-only readiness check).");
                await waitForNextSample();
                continue;
            }
            RequireHealthyDiagnostics(status);
            return;
        }
    }
    private static bool IsClientPipeStarting(string status)
    {
        string[] clientLines = status.Split('\n').Where(line => line.StartsWith("Client pipe", StringComparison.Ordinal)).ToArray();
        if (clientLines.Length != 1) return false;
        string line = clientLines[0];
        int colon = line.IndexOf(':');
        if (colon < 0 || line[(colon + 1)..].Trim() != "NOT listening") return false;
        // Every other existing diagnostic must already pass before waiting is allowed.
        try { RequireHealthyDiagnostics(status.Replace(line, line.Replace("NOT listening", "listening", StringComparison.Ordinal), StringComparison.Ordinal)); }
        catch (InvalidOperationException) { return false; }
        return true;
    }
    internal static void RequireExistingOperator(string? existing, string selected)
    {
        if (existing is not null && existing != selected)
            throw SetupFailure.Refuse($"This installation is registered to SID {existing}. Select that operator; setup does not silently transfer ownership.");
    }
}

internal sealed record BundleFile(string Path, long Bytes, string Sha256);
internal sealed record SetupManifest(string Version, string SourceCommit, string BundleSha256, BundleFile[] Files);
internal sealed record OperatorAccount(string Name, string Sid);
internal sealed record ServiceState(string Name, string Path, string Account, int Start, string State);
internal sealed record PreflightResult(string Description, bool NeedsRuntime, bool NeedsTrust, string? ExistingOperator,
    bool TrustReferenceVerified = false, bool AlreadyInstalled = false, string? InstalledVersion = null, string? ServiceSummary = null);
