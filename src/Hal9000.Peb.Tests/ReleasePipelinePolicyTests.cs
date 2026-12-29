using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ReleasePipelinePolicyTests
{
    [Fact]
    public void ProductionToolchain_IsExactlyPinnedAndLocked()
    {
        string root = FindRepositoryRoot();
        string globalJson = File.ReadAllText(Path.Combine(root, "global.json"));
        Assert.Contains("\"version\": \"10.0.405\"", globalJson, StringComparison.Ordinal);
        Assert.Contains("\"rollForward\": \"disable\"", globalJson, StringComparison.Ordinal);

        string ci = File.ReadAllText(Path.Combine(root, ".github", "workflows", "ci.yml"));
        Assert.Contains("dotnet-version: 10.0.405", ci, StringComparison.Ordinal);
        Assert.Contains("--locked-mode -r win-x64", ci, StringComparison.Ordinal);

        string[] projects = Directory.GetFiles(Path.Combine(root, "src"), "*.csproj", SearchOption.AllDirectories);
        Assert.All(projects, project => Assert.True(
            File.Exists(Path.Combine(Path.GetDirectoryName(project)!, "packages.lock.json")),
            $"Missing lock file for {project}"));
    }

    [Fact]
    public void DesktopPrerequisiteAndApplicationPacksUseTheSameServicingRelease()
    {
        string root = FindRepositoryRoot();
        using var json = System.Text.Json.JsonDocument.Parse(
            File.ReadAllText(Path.Combine(root, "setup", "runtime-package.json")));
        var spec = json.RootElement;
        Assert.Equal("win-x64", spec.GetProperty("rid").GetString());
        Assert.Equal("https://builds.dotnet.microsoft.com/dotnet/WindowsDesktop/10.0.16/windowsdesktop-runtime-10.0.16-win-x64.exe",
            spec.GetProperty("url").GetString());
        string hash = spec.GetProperty("hash").GetString()!;
        Assert.Equal("1e4789b5cae57483bf4f2f1e8fe7580e0fec466fb440eefd39230765b2eed77f32bcbe661ca3bc68450446ffb082798c3e628a0388f53096a738a464bf13d58d", hash);
        Assert.Contains("(Get-FileHash -LiteralPath $RuntimeInstaller -Algorithm SHA512).Hash -ne $runtime.hash",
            File.ReadAllText(Path.Combine(root, "setup", "Build-Setup.ps1")),
            StringComparison.OrdinalIgnoreCase);
        string package = File.ReadAllText(Path.Combine(root, "package.ps1"));
        int guard = package.IndexOf("$servicingVersion = '10.0.16'", StringComparison.Ordinal);
        Assert.True(guard >= 0 && guard < package.IndexOf("-SigningStage Payload", StringComparison.Ordinal));
    }

    [Fact]
    public void SetupBuilderAndViewerRequireTheOriginalRuntimeAndDependencyNotices()
    {
        string setup = Path.Combine(FindRepositoryRoot(), "setup");
        string builder = File.ReadAllText(Path.Combine(setup, "Build-Setup.ps1"));
        var expected = new Dictionary<string, string>
        {
            ["DOTNET-WINDOWSDESKTOP-LICENSE.txt"] = "A89886665765362EB77E0F8E26602C924520041D1711B2EEDC136434FE4D01AB",
            ["DOTNET-CORE-LICENSE.txt"] = "D7A68596AB69B06F51CA278A6545148E4269A9381C26D597C13DF5D88E08CF5B",
            ["DOTNET-THIRD-PARTY-NOTICES.txt"] = "30223B42688D7BD349B4DCF0008EE14B4F2364A6A7FC504EE2E4276F873C7E20",
            ["DOTNET-DEPENDENCY-THIRD-PARTY-NOTICES.txt"] = "6D15E10A101C6BFFF2AB4429ED061BF76C456FC4B23AD6B03E0D0F8377148A21"
        };
        var names = Praetorian.Peb.Setup.SetupPolicy.ComponentNotices;
        Assert.Equal(8, names.Distinct(StringComparer.Ordinal).Count());
        Assert.Contains("DOTNET-DEPENDENCY-LICENSE.txt", names);
        Assert.Contains("DOTNET-WINDOWS-LICENSE-INFORMATION.md", names);
        Assert.Contains("DOTNET-LIBRARY-LICENSE.txt", names);
        Assert.Contains("WINDOWS-SDK-LICENSE.txt", names);
        foreach (string name in names)
        {
            Assert.Contains($"'{name}'", builder, StringComparison.Ordinal);
            Assert.True(new FileInfo(Path.Combine(setup, name)).Length > 0);
        }
        foreach ((string name, string digest) in expected)
        {
            Assert.Contains(name, names);
            Assert.Equal(digest, Praetorian.Peb.Setup.SetupPolicy.Hash(Path.Combine(setup, name)));
        }
    }

    [Fact]
    public void ProductionPackage_UsesPayloadManifestInstallerOrderWithoutCmsFallback()
    {
        string root = FindRepositoryRoot();
        string package = File.ReadAllText(Path.Combine(root, "package.ps1"));
        int payloadSigning = package.IndexOf("-SigningStage Payload", StringComparison.Ordinal);
        int manifest = package.IndexOf("$manifestPath =", StringComparison.Ordinal);
        int installerPublish = package.IndexOf("$installerProject =", StringComparison.Ordinal);
        int installerSigning = package.IndexOf("-SigningStage Installer", StringComparison.Ordinal);

        Assert.True(payloadSigning >= 0 && payloadSigning < manifest);
        Assert.True(manifest < installerPublish && installerPublish < installerSigning);
        Assert.Contains("--locked-mode", package, StringComparison.Ordinal);
        Assert.Contains("--verify-release", package, StringComparison.Ordinal);
        Assert.Contains("downloadDependencies", package, StringComparison.Ordinal);
        Assert.DoesNotContain("--list-runtimes", package, StringComparison.Ordinal);
        Assert.DoesNotContain("SignedCms", package, StringComparison.Ordinal);
        Assert.DoesNotContain(".p7s", package, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("productVersion", package, StringComparison.Ordinal);
        Assert.Contains("-p:PebProductionBuild=true", package, StringComparison.Ordinal);

        string[] timestampPolicyFiles =
        [
            package,
            File.ReadAllText(Path.Combine(root, "Directory.Build.props")),
            File.ReadAllText(Path.Combine(root, "signing", "Sign-PebBinaries.ps1")),
            File.ReadAllText(Path.Combine(root, "signing", "PebSigning.local.props.sample"))
        ];
        Assert.All(timestampPolicyFiles, content =>
        {
            Assert.Contains("http://timestamp.digicert.com", content, StringComparison.Ordinal);
            Assert.DoesNotContain("https://timestamp.digicert.com", content, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void ProductionSigningContract_RequiresStrongKeyEkuTimestampAndIndependentVerification()
    {
        string script = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "signing", "Sign-PebBinaries.ps1"));
        Assert.Contains("1.3.6.1.5.5.7.3.3", script, StringComparison.Ordinal);
        Assert.Contains("1.3.6.1.4.1.311.10.3.13", script, StringComparison.Ordinal);
        Assert.Contains("KeySize -lt 3072", script, StringComparison.Ordinal);
        Assert.Contains("/fd SHA256 /tr $TimestampUrl /td SHA256", script, StringComparison.Ordinal);
        Assert.Contains("verify /pa /all /v", script, StringComparison.Ordinal);
        Assert.Contains("TimeStamperCertificate", script, StringComparison.Ordinal);
        Assert.DoesNotContain("@('/n'", script, StringComparison.Ordinal);
        Assert.Contains("@('/sha1', $selectedThumbprint)", script, StringComparison.Ordinal);
        Assert.Contains("SignerCertificate.Thumbprint.Replace", script, StringComparison.Ordinal);
        Assert.DoesNotContain("SkipSigning", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProductionBuild_ExcludesIgnoredLocalMsbuildImport()
    {
        string props = File.ReadAllText(Path.Combine(FindRepositoryRoot(), "Directory.Build.props"));
        Assert.Contains("'$(PebProductionBuild)' != 'true'", props, StringComparison.Ordinal);
    }

    [Fact]
    public void ProductionTrustPaths_HaveNoSecondCurrentTimeChainBuild()
    {
        string root = FindRepositoryRoot();
        string[] enforcementFiles =
        [
            Path.Combine(root, "src", "Hal9000.Peb.Authenticode", "AuthenticodeVerifier.cs"),
            Path.Combine(root, "src", "Hal9000.Peb.Client", "BrokerIdentityVerifier.cs"),
            Path.Combine(root, "src", "Hal9000.Peb.Core", "ClientIdentityVerifier.cs"),
            Path.Combine(root, "src", "Hal9000.Peb.Core", "HelperServerIdentityVerifier.cs")
        ];
        string combined = string.Join("\n", enforcementFiles.Select(File.ReadAllText));
        Assert.DoesNotContain("X509Chain", combined, StringComparison.Ordinal);
        Assert.DoesNotContain("CreateFromSignedFile", combined, StringComparison.Ordinal);
        Assert.Contains("WtdStateActionClose", combined, StringComparison.Ordinal);
    }

    private static string FindRepositoryRoot()
    {
        DirectoryInfo? cursor = new(AppContext.BaseDirectory);
        while (cursor is not null && !File.Exists(Path.Combine(cursor.FullName, "HAL9000.PEB.sln")))
            cursor = cursor.Parent;
        return cursor?.FullName ?? throw new DirectoryNotFoundException("Repository root not found.");
    }
}
