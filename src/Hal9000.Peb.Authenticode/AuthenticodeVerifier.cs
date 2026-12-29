using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Security.Cryptography.X509Certificates;

namespace Hal9000.Peb.Authenticode;

public sealed record AuthenticodeIdentity(
    string Thumbprint,
    string Publisher,
    string FileDigestAlgorithmOid,
    string TimestampDigestAlgorithmOid,
    DateTimeOffset VerificationTime,
    DateTimeOffset SignerNotAfter,
    bool HasRfc3161Timestamp);

public sealed class AuthenticodeVerificationException : InvalidOperationException
{
    public AuthenticodeVerificationException(string message, int? trustStatus = null, Exception? inner = null)
        : base(message, inner) => TrustStatus = trustStatus;

    public int? TrustStatus { get; }
}

/// <summary>
/// The single production Authenticode policy boundary for PEB. Windows WinVerifyTrust owns the
/// trust, revocation, and timestamp-lifetime decision. PEB inspects only authenticated provider
/// metadata needed to require SHA-256-or-stronger, an RFC 3161 timestamp, and an exact signer.
/// It deliberately does not rebuild the leaf chain at current wall-clock time.
/// </summary>
public static partial class AuthenticodeVerifier
{
    private const string Rfc3161CounterSignatureOid = "1.3.6.1.4.1.311.3.3.1";
    private static readonly HashSet<string> AllowedDigestOids = new(StringComparer.Ordinal)
    {
        "2.16.840.1.101.3.4.2.1", // SHA-256
        "2.16.840.1.101.3.4.2.2", // SHA-384
        "2.16.840.1.101.3.4.2.3"  // SHA-512
    };

    public static AuthenticodeIdentity Verify(
        string path,
        string? expectedThumbprint = null,
        string? expectedPublisher = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("PEB production Authenticode verification requires Windows.");

        string fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath))
            throw new FileNotFoundException("Signed production file is missing.", fullPath);

        AuthenticodeEvidence evidence = NativeWinTrust.Verify(fullPath);
        return ValidateEvidence(evidence, fullPath, expectedThumbprint, expectedPublisher);
    }

    internal static AuthenticodeIdentity ValidateEvidence(
        AuthenticodeEvidence evidence,
        string path,
        string? expectedThumbprint = null,
        string? expectedPublisher = null)
    {
        if (evidence.TrustStatus != 0)
            throw new AuthenticodeVerificationException(
                $"Authenticode validation failed for '{path}' (WinVerifyTrust 0x{evidence.TrustStatus:X8}).",
                evidence.TrustStatus);

        if (!AllowedDigestOids.Contains(evidence.FileDigestAlgorithmOid))
            throw new AuthenticodeVerificationException(
                $"Authenticode file digest for '{path}' is not SHA-256 or stronger.");
        if (!evidence.HasRfc3161Timestamp)
            throw new AuthenticodeVerificationException(
                $"Authenticode signature for '{path}' has no acceptable RFC 3161 timestamp.");
        if (!AllowedDigestOids.Contains(evidence.TimestampDigestAlgorithmOid))
            throw new AuthenticodeVerificationException(
                $"RFC 3161 timestamp digest for '{path}' is not SHA-256 or stronger.");

        string thumbprint = NormalizeThumbprint(evidence.Thumbprint);
        if (thumbprint.Length != 40 || thumbprint.Any(character => !Uri.IsHexDigit(character)))
            throw new AuthenticodeVerificationException($"Authenticode signer identity for '{path}' is malformed.");
        if (expectedThumbprint is not null &&
            !thumbprint.Equals(NormalizeThumbprint(expectedThumbprint), StringComparison.OrdinalIgnoreCase))
            throw new AuthenticodeVerificationException(
                $"Signer mismatch for '{path}': expected {NormalizeThumbprint(expectedThumbprint)}, received {thumbprint}.");

        string publisher = evidence.Publisher.Trim();
        if (publisher.Length == 0)
            throw new AuthenticodeVerificationException($"Signer publisher is empty for '{path}'.");
        if (expectedPublisher is not null &&
            !publisher.Equals(expectedPublisher.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new AuthenticodeVerificationException(
                $"Signer publisher '{publisher}' does not match expected publisher '{expectedPublisher}'.");

        return new AuthenticodeIdentity(
            thumbprint,
            publisher,
            evidence.FileDigestAlgorithmOid,
            evidence.TimestampDigestAlgorithmOid,
            evidence.VerificationTime,
            evidence.SignerNotAfter,
            evidence.HasRfc3161Timestamp);
    }

    internal static string NormalizeThumbprint(string value) =>
        value.Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();

    internal sealed record AuthenticodeEvidence(
        int TrustStatus,
        string Thumbprint,
        string Publisher,
        string FileDigestAlgorithmOid,
        string TimestampDigestAlgorithmOid,
        DateTimeOffset VerificationTime,
        DateTimeOffset SignerNotAfter,
        bool HasRfc3161Timestamp);

    private static partial class NativeWinTrust
    {
        private const uint WtdUiNone = 2;
        private const uint WtdRevokeWholeChain = 1;
        private const uint WtdChoiceFile = 1;
        private const uint WtdStateActionVerify = 1;
        private const uint WtdStateActionClose = 2;
        private const uint WtdRevocationCheckChainExcludeRoot = 0x00000080;
        private const uint WtdDisableMd2Md4 = 0x00002000;
        private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        internal static AuthenticodeEvidence Verify(string path, PinnedTrustContext? pinned = null)
        {
            using var lockedFile = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            IntPtr pathPointer = Marshal.StringToCoTaskMemUni(path);
            IntPtr fileInfoPointer = IntPtr.Zero;
            var trustData = new WinTrustData();
            bool stateOpened = false;
            Guid action = pinned is null ? GenericVerifyV2 : PinnedTrustContext.Action;

            try
            {
                var fileInfo = new WinTrustFileInfo
                {
                    StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                    FilePath = pathPointer,
                    FileHandle = lockedFile.SafeFileHandle.DangerousGetHandle()
                };
                fileInfoPointer = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
                Marshal.StructureToPtr(fileInfo, fileInfoPointer, false);

                trustData = new WinTrustData
                {
                    StructSize = (uint)Marshal.SizeOf<WinTrustData>(),
                    UiChoice = WtdUiNone,
                    RevocationChecks = WtdRevokeWholeChain,
                    UnionChoice = WtdChoiceFile,
                    FileInfo = fileInfoPointer,
                    StateAction = WtdStateActionVerify,
                    ProviderFlags = WtdRevocationCheckChainExcludeRoot | WtdDisableMd2Md4
                };
                if (pinned is not null) trustData.PolicyCallbackData = pinned.PolicyData;

                int trustStatus = WinVerifyTrust(new IntPtr(-1), action, ref trustData);
                stateOpened = trustData.StateData != IntPtr.Zero;
                if (trustStatus == 0 && pinned is not null && !pinned.PolicyAccepted)
                    throw new AuthenticodeVerificationException("Pinned verification policy was not evaluated.");
                if (trustStatus != 0)
                    return new AuthenticodeEvidence(
                        trustStatus, string.Empty, string.Empty, string.Empty, string.Empty,
                        DateTimeOffset.MinValue, DateTimeOffset.MinValue, false);

                IntPtr providerData = WTHelperProvDataFromStateData(trustData.StateData);
                if (providerData == IntPtr.Zero)
                    throw new AuthenticodeVerificationException(
                        $"WinVerifyTrust returned no provider state for '{path}'.");
                IntPtr signerPointer = WTHelperGetProvSignerFromChain(providerData, 0, false, 0);
                if (signerPointer == IntPtr.Zero)
                    throw new AuthenticodeVerificationException(
                        $"WinVerifyTrust returned no authenticated signer for '{path}'.");

                CryptProviderSigner signer = Marshal.PtrToStructure<CryptProviderSigner>(signerPointer);
                if (signer.Error != 0 || signer.SignerInfo == IntPtr.Zero)
                    throw new AuthenticodeVerificationException(
                        $"Authenticated signer metadata is invalid for '{path}' (0x{signer.Error:X8}).");
                CmsgSignerInfo signerInfo = Marshal.PtrToStructure<CmsgSignerInfo>(signer.SignerInfo);
                if (pinned is not null) RequirePinnedTimestamp(signerInfo.UnauthenticatedAttributes);
                string digestOid = Marshal.PtrToStringAnsi(signerInfo.HashAlgorithm.ObjectId)
                    ?? throw new AuthenticodeVerificationException(
                        $"Authenticated signer digest is missing for '{path}'.");
                bool hasRfc3161Timestamp = HasAttribute(
                    signerInfo.UnauthenticatedAttributes, Rfc3161CounterSignatureOid);
                string timestampDigestOid = GetTimestampDigestOid(
                    providerData, hasRfc3161Timestamp, path);

                IntPtr providerCertPointer = WTHelperGetProvCertFromChain(signerPointer, 0);
                if (providerCertPointer == IntPtr.Zero)
                    throw new AuthenticodeVerificationException(
                        $"WinVerifyTrust returned no authenticated signer certificate for '{path}'.");
                CryptProviderCertificate providerCertificate =
                    Marshal.PtrToStructure<CryptProviderCertificate>(providerCertPointer);
                if (providerCertificate.CertificateContext == IntPtr.Zero)
                    throw new AuthenticodeVerificationException(
                        $"WinVerifyTrust returned an empty signer certificate for '{path}'.");
                CertificateContext certificateContext =
                    Marshal.PtrToStructure<CertificateContext>(providerCertificate.CertificateContext);
                byte[] encodedCertificate = new byte[certificateContext.EncodedLength];
                Marshal.Copy(certificateContext.EncodedBytes, encodedCertificate, 0, encodedCertificate.Length);
                using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(encodedCertificate);

                return new AuthenticodeEvidence(
                    trustStatus,
                    certificate.Thumbprint,
                    certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false),
                    digestOid,
                    timestampDigestOid,
                    FileTimeToDateTimeOffset(signer.VerifyAsOf),
                    certificate.NotAfter.ToUniversalTime(),
                    hasRfc3161Timestamp);
            }
            finally
            {
                if (stateOpened)
                {
                    trustData.StateAction = WtdStateActionClose;
                    _ = WinVerifyTrust(new IntPtr(-1), action, ref trustData);
                }
                if (fileInfoPointer != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPointer);
                Marshal.FreeCoTaskMem(pathPointer);
            }
        }

        private static bool HasAttribute(CryptAttributes attributes, string objectId)
        {
            int attributeSize = Marshal.SizeOf<CryptAttribute>();
            for (uint index = 0; index < attributes.Count; index++)
            {
                IntPtr pointer = IntPtr.Add(attributes.Attributes, checked((int)index * attributeSize));
                CryptAttribute attribute = Marshal.PtrToStructure<CryptAttribute>(pointer);
                if (string.Equals(Marshal.PtrToStringAnsi(attribute.ObjectId), objectId, StringComparison.Ordinal))
                    return true;
            }
            return false;
        }

        private static void RequirePinnedTimestamp(CryptAttributes attributes)
        {
            int found = 0;
            for (uint i = 0; i < attributes.Count; i++)
            {
                var attribute = Marshal.PtrToStructure<CryptAttribute>(IntPtr.Add(attributes.Attributes, checked((int)i * Marshal.SizeOf<CryptAttribute>())));
                string? oid = Marshal.PtrToStringAnsi(attribute.ObjectId);
                if (oid == "1.2.840.113549.1.9.6") throw new AuthenticodeVerificationException("Legacy or mixed countersignatures are not authorized for bootstrap.");
                if (oid != Rfc3161CounterSignatureOid) continue;
                if (++found != 1 || attribute.ValueCount != 1) throw new AuthenticodeVerificationException("Exactly one RFC 3161 token is required.");
                var blob = Marshal.PtrToStructure<CryptoBlob>(attribute.Values);
                if (blob.Length == 0 || blob.Length > 1024 * 1024) throw new AuthenticodeVerificationException("Invalid timestamp token size.");
                byte[] bytes = new byte[blob.Length]; Marshal.Copy(blob.Data, bytes, 0, bytes.Length);
                RequireTimestampImprintAlgorithm(bytes);
            }
            if (found != 1) throw new AuthenticodeVerificationException("Authenticated RFC 3161 token is missing.");
        }

        private static string GetTimestampDigestOid(
            IntPtr providerData,
            bool hasRfc3161Timestamp,
            string path)
        {
            if (!hasRfc3161Timestamp) return string.Empty;
            IntPtr timestampPointer = WTHelperGetProvSignerFromChain(providerData, 0, true, 0);
            if (timestampPointer == IntPtr.Zero)
                throw new AuthenticodeVerificationException(
                    $"WinVerifyTrust returned no authenticated timestamp signer for '{path}'.");
            CryptProviderSigner timestampSigner = Marshal.PtrToStructure<CryptProviderSigner>(timestampPointer);
            if (timestampSigner.Error != 0 || timestampSigner.SignerInfo == IntPtr.Zero)
                throw new AuthenticodeVerificationException(
                    $"Authenticated timestamp metadata is invalid for '{path}' (0x{timestampSigner.Error:X8}).");
            CmsgSignerInfo timestampInfo = Marshal.PtrToStructure<CmsgSignerInfo>(timestampSigner.SignerInfo);
            return Marshal.PtrToStringAnsi(timestampInfo.HashAlgorithm.ObjectId)
                ?? throw new AuthenticodeVerificationException(
                    $"Authenticated timestamp digest is missing for '{path}'.");
        }

        private static DateTimeOffset FileTimeToDateTimeOffset(FILETIME fileTime)
        {
            long value = ((long)(uint)fileTime.dwHighDateTime << 32) | (uint)fileTime.dwLowDateTime;
            return value == 0 ? DateTimeOffset.MinValue : DateTimeOffset.FromFileTime(value);
        }

        [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true)]
        private static extern int WinVerifyTrust(
            IntPtr hwnd,
            [MarshalAs(UnmanagedType.LPStruct)] Guid actionId,
            ref WinTrustData trustData);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvSignerFromChain(
            IntPtr providerData,
            uint signerIndex,
            [MarshalAs(UnmanagedType.Bool)] bool counterSigner,
            uint counterSignerIndex);

        [DllImport("wintrust.dll", ExactSpelling = true)]
        private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint certificateIndex);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint StructSize;
            public IntPtr FilePath;
            public IntPtr FileHandle;
            public IntPtr KnownSubject;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustData
        {
            public uint StructSize;
            public IntPtr PolicyCallbackData;
            public IntPtr SipClientData;
            public uint UiChoice;
            public uint RevocationChecks;
            public uint UnionChoice;
            public IntPtr FileInfo;
            public uint StateAction;
            public IntPtr StateData;
            public IntPtr UrlReference;
            public uint ProviderFlags;
            public uint UiContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptProviderSigner
        {
            public uint StructSize;
            public FILETIME VerifyAsOf;
            public uint CertificateChainCount;
            public IntPtr CertificateChain;
            public uint SignerType;
            public IntPtr SignerInfo;
            public uint Error;
            public uint CounterSignerCount;
            public IntPtr CounterSigners;
            public IntPtr ChainContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptProviderCertificate
        {
            public uint StructSize;
            public IntPtr CertificateContext;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CertificateContext
        {
            public uint EncodingType;
            public IntPtr EncodedBytes;
            public int EncodedLength;
            public IntPtr CertificateInfo;
            public IntPtr CertificateStore;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptoBlob
        {
            public uint Length;
            public IntPtr Data;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptAlgorithmIdentifier
        {
            public IntPtr ObjectId;
            public CryptoBlob Parameters;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptAttributes
        {
            public uint Count;
            public IntPtr Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CryptAttribute
        {
            public IntPtr ObjectId;
            public uint ValueCount;
            public IntPtr Values;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct CmsgSignerInfo
        {
            public uint Version;
            public CryptoBlob Issuer;
            public CryptoBlob SerialNumber;
            public CryptAlgorithmIdentifier HashAlgorithm;
            public CryptAlgorithmIdentifier HashEncryptionAlgorithm;
            public CryptoBlob EncryptedHash;
            public CryptAttributes AuthenticatedAttributes;
            public CryptAttributes UnauthenticatedAttributes;
        }
    }
}
