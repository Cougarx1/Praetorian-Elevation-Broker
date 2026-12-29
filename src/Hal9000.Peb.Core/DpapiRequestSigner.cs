using System.Security.Cryptography;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>Persistent production approval-signing key protected with DPAPI CurrentUser under
/// the Core virtual service identity. Key creation/load failures are fatal; production never
/// falls back to the development signer.</summary>
public sealed class DpapiRequestSigner : IRequestSigningAuthority
{
    private static readonly byte[] Entropy =
        "HAL9000-PEB/approval-signing-key/v1"u8.ToArray();

    private readonly ECDsa _ecdsa;
    public string KeyId { get; }

    private DpapiRequestSigner(ECDsa ecdsa)
    {
        _ecdsa = ecdsa;
        byte[] publicKey = ecdsa.ExportSubjectPublicKeyInfo();
        try { KeyId = "ecdsa-p256-sha256:" + Convert.ToHexStringLower(SHA256.HashData(publicKey)); }
        finally { CryptographicOperations.ZeroMemory(publicKey); }
    }

    public static DpapiRequestSigner LoadOrCreate(string protectedKeyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protectedKeyPath);
        string fullPath = Path.GetFullPath(protectedKeyPath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)
            ?? throw new InvalidOperationException("Signing-key path has no parent directory."));

        byte[] protectedBytes;
        if (File.Exists(fullPath))
        {
            protectedBytes = File.ReadAllBytes(fullPath);
        }
        else
        {
            using ECDsa generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] privateKey = generated.ExportPkcs8PrivateKey();
            try
            {
                protectedBytes = ProtectedData.Protect(
                    privateKey, Entropy, DataProtectionScope.CurrentUser);
            }
            finally { CryptographicOperations.ZeroMemory(privateKey); }

            string tempPath = fullPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write,
                           FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(protectedBytes);
                    stream.Flush(flushToDisk: true);
                }

                try { File.Move(tempPath, fullPath, overwrite: false); }
                catch (IOException) when (File.Exists(fullPath)) { }
            }
            finally
            {
                if (File.Exists(tempPath)) File.Delete(tempPath);
                CryptographicOperations.ZeroMemory(protectedBytes);
            }
            protectedBytes = File.ReadAllBytes(fullPath);
        }

        byte[] pkcs8 = ProtectedData.Unprotect(
            protectedBytes, Entropy, DataProtectionScope.CurrentUser);
        CryptographicOperations.ZeroMemory(protectedBytes);
        try
        {
            ECDsa ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(pkcs8, out int read);
            if (read != pkcs8.Length)
            {
                ecdsa.Dispose();
                throw new CryptographicException("Persistent signing key contained trailing data.");
            }
            return new DpapiRequestSigner(ecdsa);
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

    public string SignBase64(ReadOnlySpan<byte> data)
        => Convert.ToBase64String(_ecdsa.SignData(data, HashAlgorithmName.SHA256));

    public bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId)
    {
        if (!string.Equals(keyId, KeyId, StringComparison.Ordinal)) return false;
        try { return _ecdsa.VerifyData(data, Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256); }
        catch (FormatException) { return false; }
    }

    public void Dispose() => _ecdsa.Dispose();
}
