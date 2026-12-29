namespace Hal9000.Peb.Contracts;

/// <summary>
/// Signs the canonical bytes of an approval (review #1). The concrete implementation lives
/// in the Core service and uses a machine-protected, service-account-scoped key (CNG/DPAPI).
/// The private key never leaves the Core process.
/// </summary>
public interface IRequestSigner
{
    /// <summary>Identifier of the signing key, recorded in the audit trail.</summary>
    string KeyId { get; }

    /// <summary>Produce a base64 detached signature over <paramref name="data"/>.</summary>
    string SignBase64(ReadOnlySpan<byte> data);
}

/// <summary>
/// Verifies an approval signature. Used at the Dispatch stage, which must NOT execute on
/// implicit trust that another internal component produced the request — only on a valid
/// signature over the exact approved descriptor hash.
/// </summary>
public interface IRequestVerifier
{
    bool Verify(ReadOnlySpan<byte> data, string signatureBase64, string keyId);
}

/// <summary>Lifetime-owned signing authority used by Core for both approval and Dispatch.</summary>
public interface IRequestSigningAuthority : IRequestSigner, IRequestVerifier, IDisposable;
