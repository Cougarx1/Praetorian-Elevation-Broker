using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Hal9000.Peb.Authenticode;

namespace Hal9000.Peb.Installer;

internal static class ReleasePackage
{
    // Exact canonical image identities: all 13 signed payload images plus the Installer.
    // Membership selects verification policy; it never substitutes for signature/manifest checks.
    private static readonly string[] FirstParty = ["Hal9000.Peb.Core.exe", "Hal9000.Peb.Core.dll",
        "Hal9000.Peb.Helper.exe", "Hal9000.Peb.Helper.dll",
        "Hal9000.Peb.ApprovalUi.exe", "Hal9000.Peb.ApprovalUi.dll",
        "Hal9000.Peb.ClaudeCodeBridge.exe", "Hal9000.Peb.ClaudeCodeBridge.dll",
        "Hal9000.Peb.SecureOperations.exe", "Hal9000.Peb.SecureOperations.dll",
        "Hal9000.Peb.Installer.exe", "Hal9000.Peb.Authenticode.dll", "Hal9000.Peb.Client.dll", "Hal9000.Peb.Contracts.dll"];

    internal static X509Certificate2 PublicCertificate(string role)
    {
        using var stream = typeof(ReleasePackage).Assembly.GetManifestResourceStream("PEB.Trust." + role + ".cer")
            ?? throw new InvalidOperationException("Production public verification material is not embedded in this engineering build.");
        using var bytes = new MemoryStream(); stream.CopyTo(bytes);
        return X509CertificateLoader.LoadCertificate(bytes.ToArray());
    }

    internal static AuthenticodeIdentity VerifyPreTrust(string directory)
    {
        TransitionPolicy policy = PublisherPolicy.Production();
        using var root = PublicCertificate("Root"); using var issuer = PublicCertificate("Issuer");
        VerifyFiles(directory, (path, firstParty) => firstParty
            ? AuthenticodeVerifier.VerifyWithPinnedHierarchy(path, policy.NewPin, policy.NewPublisher,
                root, PublisherPolicy.RootHash, issuer, PublisherPolicy.IssuerHash)
            : AuthenticodeVerifier.Verify(path));
        return AuthenticodeVerifier.VerifyWithPinnedHierarchy(Path.Combine(directory, ReleaseManifestVerifier.InstallerName),
            policy.NewPin, policy.NewPublisher, root, PublisherPolicy.RootHash, issuer, PublisherPolicy.IssuerHash);
    }

    internal static void VerifySystemTrust(string directory)
    {
        TransitionPolicy policy = PublisherPolicy.Production();
        VerifyFiles(directory, (path, firstParty) => firstParty
            ? AuthenticodeVerifier.Verify(path, policy.NewPin, policy.NewPublisher) : AuthenticodeVerifier.Verify(path));
    }

    internal static void VerifyFiles(string directory, Func<string, bool, AuthenticodeIdentity> verify, byte[]? authenticatedFixtureManifest = null)
    {
        WindowsAppLifecycle.RequireNoReparse(directory);
        foreach (string name in FirstParty)
        {
            string path = Path.Combine(directory, name);
            if (!File.Exists(path))
                throw new InvalidOperationException($"Required first-party image '{name}' is missing.");
            _ = verify(path, true);
            if (FileVersionInfo.GetVersionInfo(path).ProductVersion?.Split('+')[0] != PublisherPolicy.Version)
                throw new InvalidOperationException("Incoming executable version does not match the authorized release.");
        }
        // The signed running Installer, or the signed Setup's linked Installer assembly,
        // supplies the identical build-time manifest. Do not trust an external manifest alone.
        if (authenticatedFixtureManifest is null) ReleaseManifestVerifier.Verify(directory, PublisherPolicy.Version);
        else ReleaseManifestVerifier.Verify(directory, authenticatedFixtureManifest, PublisherPolicy.Version);
        foreach (string path in SafeReleaseTree.EnumerateFiles(directory).Where(p => p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)))
        {
            if (Path.GetFileName(path).Equals("Hal9000.Peb.DemoClient.exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Development client is prohibited in a production package.");
            if (FirstParty.Contains(Path.GetRelativePath(directory, path), StringComparer.OrdinalIgnoreCase)) continue;
            if (FirstParty.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("First-party images must use their canonical package-root paths.");
            // Only exact external images admitted by the authenticated manifest reach this branch.
            // An extra executable, even with a valid signature or a familiar prefix, fails above.
            _ = verify(path, false);
        }
    }
}
