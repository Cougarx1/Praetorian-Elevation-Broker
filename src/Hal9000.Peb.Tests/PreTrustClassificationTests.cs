using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Installer;
using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class PreTrustClassificationTests
{
    // Independent inventory extracted from the unchanged r1 archive and signature receipt,
    // not from ReleasePackage's classification. See the fixture's hashes and source commit.
    private static Image[] Images()
    {
        using var stream = typeof(PreTrustClassificationTests).Assembly
            .GetManifestResourceStream("PEB.Tests.Frozen125ImageInventory.json")!;
        using var json = JsonDocument.Parse(stream);
        return json.RootElement.GetProperty("Images").Deserialize<Image[]>()!;
    }

    [Fact]
    public void CompleteFrozenReleaseInventory_RoutesAllFourteenFirstPartyImagesToPinnedVerification()
    {
        Image[] inventory = Images();
        Assert.Equal(438, inventory.Length);
        Assert.Equal(14, inventory.Count(i => i.FirstParty));
        using var package = new Package(typeof(PreTrustClassificationTests).Assembly.Location, allExternal: true);
        var observed = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        ReleasePackage.VerifyFiles(package.Directory, (path, firstParty) =>
        {
            string name = Path.GetRelativePath(package.Directory, path).Replace('\\', '/');
            Assert.True(observed.TryAdd(name, firstParty), "An image must be verified exactly once: " + name);
            return RoutingIdentity;
        }, package.Manifest);
        Assert.Equal(inventory.Length, observed.Count);
        foreach (Image image in inventory)
            Assert.True(observed.TryGetValue(image.Path, out bool route) && route == image.FirstParty,
                "Wrong verification route for frozen image: " + image.Path);
        Assert.True(observed["Hal9000.Peb.ApprovalUi.dll"]);
        Assert.False(observed["coreclr.dll"]);
    }

    [Fact]
    public void CompleteUntrustedSyntheticPackage_PassesPinnedPolicyWithoutProvisioningTrust()
    {
        string[] before = StoreInventory();
        using var fixture = new PreTrustNativeTests.SignedFixture();
        using var package = new Package(fixture.Path);
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.Verify(fixture.Path));
        int pinned = 0, system = 0;
        ReleasePackage.VerifyFiles(package.Directory, (path, firstParty) =>
        {
            if (firstParty) { pinned++; return fixture.Verify(path); }
            system++; return AuthenticodeVerifier.Verify(path);
        }, package.Manifest);
        Assert.Equal(14, pinned);
        Assert.Equal(1, system); // Existing public Microsoft SDK host; never executed.
        Assert.Equal(before, StoreInventory());
    }

    [Theory]
    [InlineData("wrong-signer")]
    [InlineData("modified")]
    [InlineData("unsigned")]
    [InlineData("missing")]
    [InlineData("unlisted-exe")]
    [InlineData("unlisted-dll")]
    [InlineData("unlisted-prefix")]
    [InlineData("nested-first-party")]
    [InlineData("manifest-mismatch")]
    public void RefusalsStopSetupBeforeTrustAndTransitionInspection(string fault)
    {
        string[] before = StoreInventory();
        using var fixture = new PreTrustNativeTests.SignedFixture();
        using var package = new Package(fixture.Path);
        string target = Path.Combine(package.Directory, "Hal9000.Peb.ApprovalUi.dll");
        if (fault == "wrong-signer")
        {
            using var other = new PreTrustNativeTests.SignedFixture();
            File.Copy(other.Path, target, true);
            package.BindManifest(); // Hash-valid wrong signer must still fail cryptography.
        }
        if (fault == "modified")
        {
            byte[] bytes = File.ReadAllBytes(target); bytes[1024] ^= 1; File.WriteAllBytes(target, bytes);
            package.BindManifest(); // Do not let a manifest mismatch mask signature rejection.
        }
        if (fault == "unsigned")
        {
            File.Copy(typeof(PreTrustClassificationTests).Assembly.Location, target, true);
            package.BindManifest();
        }
        if (fault == "missing") { File.Delete(target); package.BindManifest(); }
        if (fault.StartsWith("unlisted-", StringComparison.Ordinal))
        {
            string name = fault switch { "unlisted-exe" => "unexpected.exe", "unlisted-prefix" => "Hal9000.Peb.Unapproved.dll", _ => "unexpected.dll" };
            File.Copy(fixture.Path, Path.Combine(package.Directory, name)); // Valid signature, not approved inventory.
        }
        if (fault == "nested-first-party")
        {
            System.IO.Directory.CreateDirectory(Path.Combine(package.Directory, "nested"));
            File.Copy(fixture.Path, Path.Combine(package.Directory, "nested", "Hal9000.Peb.ApprovalUi.dll"));
            package.BindManifest(); // Even an authenticated inventory must not alias a canonical component.
        }
        if (fault == "manifest-mismatch")
            File.AppendAllText(Path.Combine(package.Directory, ReleaseManifestVerifier.ExternalManifestName), " ");
        var stages = new List<string>();
        Exception error = Assert.ThrowsAny<InvalidOperationException>(() => SetupEngine.InspectBeforeTrust(
            _ => { }, () => stages.Add("setup"), () =>
            {
                stages.Add("payload");
                ReleasePackage.VerifyFiles(package.Directory, (path, firstParty) => firstParty
                    ? fixture.Verify(path) : AuthenticodeVerifier.Verify(path), package.Manifest);
            }, () => stages.Add("transition"), () => { stages.Add("root"); return false; },
            () => { stages.Add("issuer"); return false; }));
        if (fault is "wrong-signer" or "modified" or "unsigned") Assert.IsType<AuthenticodeVerificationException>(error);
        Assert.Equal(new[] { "setup", "payload" }, stages);
        Assert.Equal(before, StoreInventory());
    }

    private static readonly AuthenticodeIdentity RoutingIdentity = new(new string('A', 40), "Routing fixture",
        "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.1", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1), true);

    private static string[] StoreInventory()
    {
        var entries = new List<string>();
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        foreach (var name in new[] { StoreName.Root, StoreName.CertificateAuthority, StoreName.TrustedPublisher, StoreName.Disallowed })
        {
            using var store = new X509Store(name, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var cert in store.Certificates)
                using (cert) entries.Add(location + "/" + name + "/" + cert.GetCertHashString(HashAlgorithmName.SHA256));
        }
        string[] result = entries.Order(StringComparer.Ordinal).ToArray();
        string? evidence = Environment.GetEnvironmentVariable("PEB_TEST_PUBLIC_EVIDENCE");
        if (!string.IsNullOrEmpty(evidence))
        {
            string directory = Path.Combine(evidence, "classification-store-observations"); System.IO.Directory.CreateDirectory(directory);
            File.WriteAllText(Path.Combine(directory, Guid.NewGuid().ToString("N") + ".json"), JsonSerializer.Serialize(result));
        }
        return result;
    }

    private sealed record Image(string Path, string SHA256, long Bytes, bool FirstParty, string? ManifestProductVersion);

    private sealed class Package : IDisposable
    {
        internal string Directory { get; } = Path.Combine(Path.GetTempPath(), "PEB-classification-" + Guid.NewGuid().ToString("N"));
        internal byte[] Manifest { get; private set; } = [];
        private readonly Dictionary<string, Image> _images = Images().ToDictionary(i => i.Path, StringComparer.OrdinalIgnoreCase);
        internal Package(string firstPartyImage, bool allExternal = false)
        {
            System.IO.Directory.CreateDirectory(Directory);
            foreach (Image image in _images.Values.Where(i => i.FirstParty || allExternal))
            {
                string path = Path.Combine(Directory, image.Path); System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                if (image.FirstParty) File.Copy(firstPartyImage, path);
                else File.WriteAllText(path, "Synthetic routing-only external image: " + image.Path);
            }
            if (!allExternal) File.Copy(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"), Path.Combine(Directory, "dotnet.exe"));
            BindManifest();
        }
        internal void BindManifest()
        {
            Manifest = JsonSerializer.SerializeToUtf8Bytes(new
            {
                schemaVersion = 2, packageVersion = "1.2.5", sourceCommit = new string('c', 40),
                build = new { sdkVersion = "10.0.405", dotnetRuntimeVersion = "synthetic-fixture", runtimePacks = new[] { "synthetic-fixture" },
                    windowsSdkVersion = "synthetic", signToolVersion = "synthetic-mssign32", targetRid = "win-x64", architecture = "x64", configuration = "Release", dependencyLockState = "locked" },
                files = System.IO.Directory.EnumerateFiles(Directory, "*", SearchOption.AllDirectories)
                    .Where(p => Path.GetFileName(p) is not ReleaseManifestVerifier.ExternalManifestName and not ReleaseManifestVerifier.InstallerName)
                    .Select(p => new { path = Path.GetRelativePath(Directory, p).Replace('\\', '/'),
                        sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(p))), bytes = new FileInfo(p).Length,
                        productVersion = _images.GetValueOrDefault(Path.GetRelativePath(Directory, p).Replace('\\', '/'))?.ManifestProductVersion })
            });
            File.WriteAllBytes(Path.Combine(Directory, ReleaseManifestVerifier.ExternalManifestName), Manifest);
        }
        public void Dispose()
        {
            string? evidence = Environment.GetEnvironmentVariable("PEB_TEST_PUBLIC_EVIDENCE");
            if (!string.IsNullOrEmpty(evidence))
            {
                string target = Path.Combine(evidence, "classification-packages", Path.GetFileName(Directory));
                System.IO.Directory.CreateDirectory(target);
                foreach (string file in System.IO.Directory.EnumerateFiles(Directory, "*", SearchOption.AllDirectories))
                {
                    string copy = Path.Combine(target, Path.GetRelativePath(Directory, file));
                    System.IO.Directory.CreateDirectory(Path.GetDirectoryName(copy)!); File.Copy(file, copy);
                }
                File.WriteAllBytes(Path.Combine(target, "authenticated-fixture-manifest.json"), Manifest);
            }
            System.IO.Directory.Delete(Directory, recursive: true);
        }
    }
}
