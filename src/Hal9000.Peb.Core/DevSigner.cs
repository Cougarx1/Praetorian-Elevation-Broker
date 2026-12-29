using System.Security.Cryptography;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 1 development signer/verifier: an ephemeral ECDSA P-256 key generated at startup.
/// It satisfies <see cref="IRequestSigner"/>/<see cref="IRequestVerifier"/> so the signed
/// <see cref="ApprovedRequest"/> flow (review #1) can be wired and tested. Phase 2+ replaces this
/// with a machine-protected, service-account-scoped key (CNG) whose private material never leaves
/// the Core process and survives restarts.
/// </summary>
public sealed class DevSigner : IRequestSigningAuthority
{
    private readonly ECDsa _ecdsa;

    public string KeyId { get; }

    private DevSigner(ECDsa ecdsa, string keyId)
    {
        _ecdsa = ecdsa;
        KeyId = keyId;
    }

    public static DevSigner Create()
        => new(ECDsa.Create(ECCurve.NamedCurves.nistP256), "dev-ephemeral-p256");

    public string SignBase64(ReadOnlySpan<byte> data)
        => Convert.ToBase64String(_ecdsa.SignData(data, HashAlgorithmName.SHA256));

    public bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId)
    {
        if (!string.Equals(keyId, KeyId, StringComparison.Ordinal))
        {
            return false;
        }
        return _ecdsa.VerifyData(data, Convert.FromBase64String(signatureBase64), HashAlgorithmName.SHA256);
    }

    public void Dispose() => _ecdsa.Dispose();
}
