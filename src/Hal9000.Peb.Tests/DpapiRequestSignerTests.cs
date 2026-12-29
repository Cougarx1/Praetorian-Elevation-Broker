using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class DpapiRequestSignerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "peb-signer-test-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void PersistentKey_VerifiesAcrossReload_AndHasStableDerivedKeyId()
    {
        string path = Path.Combine(_root, "approval-key.dpapi");
        byte[] data = "approved request"u8.ToArray();
        string signature;
        string keyId;
        using (var first = DpapiRequestSigner.LoadOrCreate(path))
        {
            signature = first.SignBase64(data);
            keyId = first.KeyId;
        }
        using var second = DpapiRequestSigner.LoadOrCreate(path);
        Assert.Equal(keyId, second.KeyId);
        Assert.True(second.Verify(data, signature, keyId));
        Assert.False(second.Verify("different"u8, signature, keyId));
    }

    [Fact]
    public void CorruptedProtectedKey_FailsClosed()
    {
        Directory.CreateDirectory(_root);
        string path = Path.Combine(_root, "approval-key.dpapi");
        File.WriteAllBytes(path, [1, 2, 3, 4]);
        Assert.ThrowsAny<Exception>(() => DpapiRequestSigner.LoadOrCreate(path));
    }

    public void Dispose()
    {
        if (Directory.Exists(_root)) Directory.Delete(_root, recursive: true);
    }
}
