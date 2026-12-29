using System.Security.Cryptography;
using System.Text.Json;
using Hal9000.Peb.Installer;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class PreTrustPackageTests
{
    [Theory]
    [InlineData("valid")][InlineData("external-manifest")][InlineData("payload")][InlineData("installer")][InlineData("extra")]
    public void NativeSignaturesAndAuthenticatedManifestBothGatePackageAcceptance(string scenario)
    {
        using var fixture = new PreTrustNativeTests.SignedFixture();
        string directory = Path.Combine(Path.GetDirectoryName(fixture.Path)!, "package"); Directory.CreateDirectory(directory);
        string[] names = ["Hal9000.Peb.Core.exe", "Hal9000.Peb.Helper.exe", "Hal9000.Peb.ApprovalUi.exe",
            "Hal9000.Peb.ClaudeCodeBridge.exe", "Hal9000.Peb.SecureOperations.exe", "Hal9000.Peb.Authenticode.dll",
            "Hal9000.Peb.Client.dll", "Hal9000.Peb.Contracts.dll", "Hal9000.Peb.Installer.exe",
            "Hal9000.Peb.Core.dll", "Hal9000.Peb.Helper.dll", "Hal9000.Peb.ApprovalUi.dll",
            "Hal9000.Peb.ClaudeCodeBridge.dll", "Hal9000.Peb.SecureOperations.dll"];
        // Schema v2 records companion DLL versions as null; ReleasePackage checks their PE versions.
        string[] companions = ["Hal9000.Peb.Core.dll", "Hal9000.Peb.Helper.dll", "Hal9000.Peb.ApprovalUi.dll",
            "Hal9000.Peb.ClaudeCodeBridge.dll", "Hal9000.Peb.SecureOperations.dll"];
        foreach (string name in names) File.Copy(fixture.Path, Path.Combine(directory, name));
        byte[] manifest = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = 2, packageVersion = "1.2.5", sourceCommit = new string('c', 40),
            build = new { sdkVersion = "10.0.405", dotnetRuntimeVersion = "10.0.16", runtimePacks = new[] { "synthetic-fixture" },
                windowsSdkVersion = "10.0.26100.0", signToolVersion = "synthetic-mssign32", targetRid = "win-x64", architecture = "x64", configuration = "Release", dependencyLockState = "locked" },
            files = names.Where(n => n != ReleaseManifestVerifier.InstallerName).Select(n => new
            { path = n, sha256 = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(fixture.Path))), bytes = new FileInfo(fixture.Path).Length, productVersion = companions.Contains(n) ? null : "1.2.5" })
        });
        File.WriteAllBytes(Path.Combine(directory, ReleaseManifestVerifier.ExternalManifestName), manifest);
        if (scenario == "external-manifest") File.AppendAllText(Path.Combine(directory, ReleaseManifestVerifier.ExternalManifestName), " ");
        if (scenario is "payload" or "installer")
        {
            string path = Path.Combine(directory, scenario == "payload" ? names[0] : ReleaseManifestVerifier.InstallerName);
            byte[] bytes = File.ReadAllBytes(path); bytes[1024] ^= 1; File.WriteAllBytes(path, bytes);
        }
        if (scenario == "extra") File.WriteAllText(Path.Combine(directory, "unlisted.txt"), "unapproved");
        Exception? error = Record.Exception(() => ReleasePackage.VerifyFiles(directory, (path, _) => fixture.Verify(path), manifest));
        if (scenario == "valid") Assert.Null(error); else Assert.IsAssignableFrom<InvalidOperationException>(error);
    }
}
