using System.Security.Cryptography;
using System.Text.Json;
using Hal9000.Peb.Installer;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ReleaseManifestVerifierTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "peb-manifest-" + Guid.NewGuid().ToString("N"));

    public ReleaseManifestVerifierTests() => Directory.CreateDirectory(_root);
    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void ByteIdenticalEmbeddedAndExternalManifest_WithExactPayload_Passes()
    {
        byte[] manifest = CreateRelease();
        ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0");
    }

    [Fact]
    public void PreviousSdkIsRefusedEvenWhenManifestsAgree()
    {
        var json = System.Text.Json.Nodes.JsonNode.Parse(CreateRelease())!;
        json["build"]!["sdkVersion"] = "10.0.400";
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(json);
        File.WriteAllBytes(Path.Combine(_root, ReleaseManifestVerifier.ExternalManifestName), bytes);
        var error = Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, bytes, "1.1.0"));
        Assert.Contains("build provenance", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AlteredExternalManifest_FailsBeforeParsing()
    {
        byte[] embedded = CreateRelease();
        File.AppendAllText(Path.Combine(_root, ReleaseManifestVerifier.ExternalManifestName), " ");
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, embedded, "1.1.0"));
    }

    [Fact]
    public void AlteredEmbeddedManifestFixture_FailsClosed()
    {
        byte[] embedded = CreateRelease();
        embedded[embedded.Length / 2] ^= 1;
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, embedded, "1.1.0"));
    }

    [Fact]
    public void MissingOrAlteredPayload_FailsClosed()
    {
        byte[] manifest = CreateRelease();
        string payload = Path.Combine(_root, "payload.bin");
        File.Delete(payload);
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0"));

        File.WriteAllText(payload, "altered");
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0"));
    }

    [Fact]
    public void ExtraPayloadIncludingLegacyDetachedCms_FailsClosed()
    {
        byte[] manifest = CreateRelease();
        File.WriteAllText(Path.Combine(_root, "release-manifest.sha256.json.p7s"), "obsolete");
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0"));
    }

    [Fact]
    public void DuplicateManifestPath_FailsClosed()
    {
        byte[] manifest = CreateRelease(duplicatePayloadEntry: true);
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0"));
    }

    [Fact]
    public void DuplicateJsonProperty_FailsClosed()
    {
        byte[] original = CreateRelease();
        string json = System.Text.Encoding.UTF8.GetString(original);
        byte[] duplicated = System.Text.Encoding.UTF8.GetBytes(
            json.Replace("{\"schemaVersion\":2", "{\"schemaVersion\":2,\"schemaVersion\":2", StringComparison.Ordinal));
        File.WriteAllBytes(Path.Combine(_root, ReleaseManifestVerifier.ExternalManifestName), duplicated);
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, duplicated, "1.1.0"));
    }

    [Fact]
    public void WrongPackageVersion_FailsClosed()
    {
        byte[] manifest = CreateRelease();
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "2.0.0"));
    }

    [Fact]
    public void WrongFirstPartyPayloadVersion_FailsClosed()
    {
        byte[] manifest = CreateRelease(firstPartyProductVersion: "2.0.0");
        Assert.Throws<InvalidOperationException>(() =>
            ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0"));
    }

    [Fact]
    public void ArchivedPayloadInventory_IsIndependentOfExpiredLeafWallClock()
    {
        byte[] manifest = CreateRelease();
        ReleaseManifestVerifier.Verify(_root, manifest, "1.1.0");
    }

    [Fact]
    public void ExecutingInstallerMustBeCanonicalAdjacentFile()
    {
        string canonical = Path.Combine(_root, ReleaseManifestVerifier.InstallerName);
        File.WriteAllText(canonical, "installer");
        ReleaseManifestVerifier.RequireCanonicalRunningInstaller(_root, canonical);
        Assert.Throws<InvalidOperationException>(() => ReleaseManifestVerifier.RequireCanonicalRunningInstaller(
            _root, Path.Combine(_root, "renamed-installer.exe")));
    }

    private byte[] CreateRelease(bool duplicatePayloadEntry = false, string? firstPartyProductVersion = null)
    {
        File.WriteAllText(Path.Combine(_root, ReleaseManifestVerifier.InstallerName), "synthetic installer");
        string payloadName = firstPartyProductVersion is null ? "payload.bin" : "Hal9000.Peb.Core.exe";
        string payloadPath = Path.Combine(_root, payloadName);
        if (firstPartyProductVersion is null)
            File.WriteAllText(payloadPath, "synthetic payload");
        else
            File.Copy(typeof(ReleaseManifestVerifierTests).Assembly.Location, payloadPath);
        string hash = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(payloadPath)));
        var entry = new
        {
            path = payloadName,
            sha256 = hash,
            bytes = new FileInfo(payloadPath).Length,
            productVersion = firstPartyProductVersion
        };
        object[] files = duplicatePayloadEntry ? [entry, entry] : [entry];
        byte[] manifest = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 2,
            packageVersion = "1.1.0",
            sourceCommit = new string('a', 40),
            build = new
            {
                sdkVersion = "10.0.405",
                dotnetRuntimeVersion = "10.0.0",
                runtimePacks = new[] { "Microsoft.NETCore.App.Runtime.win-x64/10.0.0" },
                windowsSdkVersion = "10.0.26100.0",
                signToolVersion = "10.0.26100.0",
                targetRid = "win-x64",
                architecture = "x64",
                configuration = "Release",
                dependencyLockState = "locked"
            },
            files
        });
        File.WriteAllBytes(Path.Combine(_root, ReleaseManifestVerifier.ExternalManifestName), manifest);
        return manifest;
    }
}
