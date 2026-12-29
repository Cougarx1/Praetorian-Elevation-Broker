using System.IO.Compression;
using System.Security.Cryptography;
using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SetupBundleTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "PebBundle-" + Guid.NewGuid().ToString("N"));
    public SetupBundleTests() => Directory.CreateDirectory(_root);
    private (string Zip, SetupManifest Manifest) Create(string entry = "payload/file.txt", bool extra = false)
    {
        string zip = Path.Combine(_root, "bundle.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            using (var output = archive.CreateEntry(entry).Open()) output.Write("approved"u8);
            if (extra) { using var output = archive.CreateEntry("extra.exe").Open(); output.Write("extra"u8); }
        }
        return (zip, new(SetupPolicy.Version, new string('a', 40), SetupPolicy.Hash(zip),
            [new(entry, 8, Convert.ToHexString(SHA256.HashData("approved"u8)))]));
    }
    [Fact]
    public void RequiredNoticesMustBePresentAndNonemptyRegardlessOfRuntimeDetection()
    {
        var entries = SetupPolicy.ComponentNotices
            .Select(name => new BundleFile(name, 1, new string('0', 64))).ToArray();
        var manifest = new SetupManifest(SetupPolicy.Version, new string('b', 40), new string('0', 64), entries);
        SetupPolicy.RequireNotices(manifest);
        foreach (var notice in entries)
        {
            var missing = manifest with { Files = entries.Where(f => f != notice).ToArray() };
            var empty = manifest with { Files = [.. missing.Files, notice with { Bytes = 0 }] };
            Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireNotices(missing));
            Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireNotices(empty));
        }
    }

    [Fact]
    public void ExactInventoryExtractsUnderDestination()
    {
        var (zip, manifest) = Create();
        BundleReader.Extract(zip, manifest, Path.Combine(_root, "out"));
        Assert.Equal("approved", File.ReadAllText(Path.Combine(_root, "out", "payload", "file.txt")));
    }
    [Fact]
    public void TamperedBundleStopsBeforeExtraction()
    {
        var (zip, manifest) = Create();
        File.AppendAllText(zip, "tampering");
        Assert.Throws<InvalidOperationException>(() => BundleReader.Extract(zip, manifest, Path.Combine(_root, "out")));
        Assert.False(Directory.Exists(Path.Combine(_root, "out")));
    }
    [Fact]
    public void UnlistedExecutableIsRejected()
    {
        var (zip, manifest) = Create(extra: true);
        Assert.Throws<InvalidOperationException>(() => BundleReader.Extract(zip, manifest, Path.Combine(_root, "out")));
    }
    [Fact]
    public void ManifestFileDigestIsEnforced()
    {
        var (zip, manifest) = Create();
        manifest.Files[0] = manifest.Files[0] with { Sha256 = new string('0', 64) };
        Assert.Throws<InvalidOperationException>(() => BundleReader.Extract(zip, manifest, Path.Combine(_root, "out")));
    }
    [Fact]
    public void TraversalIsRejectedEvenIfArchiveHashMatches()
    {
        var (zip, manifest) = Create("../escape");
        Assert.Throws<InvalidOperationException>(() => BundleReader.Extract(zip, manifest, Path.Combine(_root, "out")));
        Assert.False(File.Exists(Path.Combine(_root, "escape")));
    }
    public void Dispose() => Directory.Delete(_root, recursive: true);
}
