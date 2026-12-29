using System.ComponentModel;
using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Hal9000.Peb.Authenticode;

public static partial class AuthenticodeVerifier
{
    private static void RequireTimestampImprintAlgorithm(byte[] authenticatedToken)
    {
        try
        {
            var outer = new AsnReader(authenticatedToken, AsnEncodingRules.BER).ReadSequence();
            if (outer.ReadObjectIdentifier() != "1.2.840.113549.1.7.2") throw new CryptographicException();
            var signed = outer.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
            _ = signed.ReadInteger(); _ = signed.ReadSetOf();
            var content = signed.ReadSequence();
            if (content.ReadObjectIdentifier() != "1.2.840.113549.1.9.16.1.4") throw new CryptographicException();
            byte[] infoBytes = content.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
            var info = new AsnReader(infoBytes, AsnEncodingRules.BER).ReadSequence();
            _ = info.ReadInteger(); _ = info.ReadObjectIdentifier();
            var imprint = info.ReadSequence();
            string algorithm = imprint.ReadSequence().ReadObjectIdentifier();
            if (!AllowedDigestOids.Contains(algorithm)) throw new CryptographicException();
        }
        catch (Exception error) when (error is AsnContentException or CryptographicException)
        { throw new AuthenticodeVerificationException("RFC 3161 message imprint is not an authorized SHA-256-or-stronger digest.", inner: error); }
    }
    /// <summary>Installer bootstrap only. Pins must come from independently authenticated policy,
    /// never from the executable being inspected. Does not provision Windows trust or replace Verify.</summary>
    public static AuthenticodeIdentity VerifyWithPinnedHierarchy(string path, string leafPin, string publisher,
        X509Certificate2 root, string rootSha256, X509Certificate2 issuer, string issuerSha256)
    {
        RequirePublicPin(root, rootSha256);
        RequirePublicPin(issuer, issuerSha256);
        using var context = new PinnedTrustContext(root, issuer, leafPin, publisher);
        return VerifyPinned(path, leafPin, publisher, context);
    }

    private static AuthenticodeIdentity VerifyPinned(string path, string pin, string publisher, PinnedTrustContext context)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        string fullPath = Path.GetFullPath(path);
        return ValidateEvidence(NativeWinTrust.Verify(fullPath, context), fullPath, pin, publisher);
    }

    internal static AuthenticodeIdentity VerifyPinnedFixture(string path, string pin, string publisher,
        X509Certificate2 root, X509Certificate2 issuer, X509Certificate2 timestampRoot, byte[][] crls)
    {
        // Accessible only to the test assembly. No shipping caller can select a private TSA root or CRLs.
        using var context = new PinnedTrustContext(root, issuer, pin, publisher, timestampRoot, crls);
        return VerifyPinned(path, pin, publisher, context);
    }

    private static void RequirePublicPin(X509Certificate2 certificate, string hash)
    {
        if (certificate.HasPrivateKey || hash.Length != 64 || !hash.All(Uri.IsHexDigit) ||
            !CryptographicOperations.FixedTimeEquals(SHA256.HashData(certificate.RawData), Convert.FromHexString(hash)))
            throw new AuthenticodeVerificationException("Public hierarchy does not match its authenticated SHA-256 pin.");
    }

    private sealed class PinnedTrustContext : IDisposable
    {
        internal static readonly Guid Action = new("fc451c16-ac75-11d1-b4b8-00c04fb66ea0");
        private const uint ChainRevocationExcludeRoot = 0x40000000;
        private const int PolicyFailure = unchecked((int)0x800B0004);
        private readonly List<IntPtr> _allocations = [];
        private readonly List<IntPtr> _stores = [];
        private readonly List<IntPtr> _engines = [];
        private readonly ChainCallback _callback;
        private readonly string _leafPin, _publisher, _rootPin, _issuerPin;
        internal IntPtr PolicyData { get; private set; }
        internal bool PolicyAccepted { get; private set; }

        internal PinnedTrustContext(X509Certificate2 root, X509Certificate2 issuer, string pin, string publisher,
            X509Certificate2? testTimestampRoot = null, byte[][]? testCrls = null)
        {
            _leafPin = NormalizeThumbprint(pin);
            if (_leafPin.Length != 40 || !_leafPin.All(Uri.IsHexDigit) || string.IsNullOrWhiteSpace(publisher))
                throw new AuthenticodeVerificationException("An exact approved leaf pin and publisher are required.");
            _publisher = publisher;
            _rootPin = root.GetCertHashString(HashAlgorithmName.SHA256);
            _issuerPin = issuer.GetCertHashString(HashAlgorithmName.SHA256);
            _callback = Evaluate;
            try
            {
                IntPtr signer = CreateEngine(root, [issuer], testCrls ?? []);
                IntPtr timestamp = testTimestampRoot is null ? IntPtr.Zero : CreateEngine(testTimestampRoot, [], testCrls ?? []);
                PolicyData = Alloc(new ChainPolicyData
                {
                    Size = (uint)Marshal.SizeOf<ChainPolicyData>(),
                    Signer = ChainInfo(signer, "1.3.6.1.5.5.7.3.3"),
                    Timestamp = ChainInfo(timestamp, "1.3.6.1.5.5.7.3.8"),
                    Callback = Marshal.GetFunctionPointerForDelegate(_callback)
                });
            }
            catch { Dispose(); throw; }
        }

        private IntPtr ChainInfo(IntPtr engine, string usage)
        {
            IntPtr oid = Marshal.StringToCoTaskMemAnsi(usage); _allocations.Add(oid);
            IntPtr oids = Marshal.AllocCoTaskMem(IntPtr.Size); _allocations.Add(oids); Marshal.WriteIntPtr(oids, oid);
            var parameters = new ChainParameters
            {
                Size = (uint)Marshal.SizeOf<ChainParameters>(),
                Usage = new UsageMatch { Usage = new Usage { Count = 1, Oids = oids } },
                Timeout = 20_000
            };
            return Alloc(new ChainCreateInfo
            {
                Size = (uint)Marshal.SizeOf<ChainCreateInfo>(), Engine = engine,
                Parameters = Alloc(parameters), Flags = ChainRevocationExcludeRoot
            });
        }

        private IntPtr CreateEngine(X509Certificate2 root, X509Certificate2[] intermediates, byte[][] crls)
        {
            IntPtr roots = OpenMemoryStore();
            Add(roots, root);
            IntPtr extra = OpenMemoryStore();
            foreach (var certificate in intermediates) Add(extra, certificate);
            foreach (byte[] crl in crls)
                if (!CertAddEncodedCRLToStore(extra, 1, crl, (uint)crl.Length, 4, IntPtr.Zero)) throw new Win32Exception();
            IntPtr additional = Marshal.AllocCoTaskMem(IntPtr.Size); _allocations.Add(additional);
            Marshal.WriteIntPtr(additional, extra);
            var config = new EngineConfig
            {
                Size = (uint)Marshal.SizeOf<EngineConfig>(), ExclusiveRoot = roots,
                AdditionalCount = 1, Additional = additional, Timeout = 20_000
            };
            if (!CertCreateCertificateChainEngine(ref config, out IntPtr engine)) throw new Win32Exception();
            _engines.Add(engine);
            return engine;
        }

        private IntPtr OpenMemoryStore()
        {
            // CERT_STORE_PROV_MEMORY: never opens a persistent Windows certificate store.
            IntPtr store = CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0x2000, IntPtr.Zero);
            if (store == IntPtr.Zero) throw new Win32Exception();
            _stores.Add(store); return store;
        }
        private static void Add(IntPtr store, X509Certificate2 certificate)
        {
            byte[] bytes = certificate.RawData;
            if (!CertAddEncodedCertificateToStore(store, 1, bytes, (uint)bytes.Length, 4, IntPtr.Zero)) throw new Win32Exception();
        }

        private int Evaluate(IntPtr provider, uint stepError, uint registryPolicy, uint count, IntPtr signers, IntPtr argument)
        {
            try
            {
                PolicyAccepted = false;
                if (stepError != 0) return unchecked((int)stepError);
                // Personal-trust-only policy cannot be satisfied by this temporary bootstrap context.
                if ((registryPolicy & 0x40000) != 0 || count != 1 || signers == IntPtr.Zero) return PolicyFailure;
                ChainSigner signer = Marshal.PtrToStructure<ChainSigner>(Marshal.ReadIntPtr(signers));
                if (signer.Error != 0 || signer.Type != 0 || signer.CounterCount != 1 || signer.Counters == IntPtr.Zero)
                    return PolicyFailure;
                // Zero ignore flags: expiry, revocation and offline failures must not be waived.
                using var authExtra = new NativeValue<AuthExtra>(new AuthExtra
                { Size = (uint)Marshal.SizeOf<AuthExtra>(), Signer = signer.MessageSigner, RegistryPolicy = registryPolicy & 0x10000 });
                int result = CheckPolicy(signer.Chain, 2, authExtra.Pointer);
                if (result != 0) return result;
                CheckExactSignerChain(signer.Chain);
                ChainSigner timestamp = Marshal.PtrToStructure<ChainSigner>(Marshal.ReadIntPtr(signer.Counters));
                if (timestamp.Error != 0 || timestamp.Type != 0x10 || timestamp.CounterCount != 0) return PolicyFailure;
                using var tsExtra = new NativeValue<TsExtra>(new TsExtra
                { Size = (uint)Marshal.SizeOf<TsExtra>(), RegistryPolicy = registryPolicy & 0x10000 });
                result = CheckPolicy(timestamp.Chain, 3, tsExtra.Pointer);
                if (result != 0) return result;
                PolicyAccepted = true;
                return 0;
            }
            catch { return PolicyFailure; } // Never allow a managed exception across the native callback.
        }

        private void CheckExactSignerChain(IntPtr chainPointer)
        {
            var chain = Marshal.PtrToStructure<ChainContext>(chainPointer);
            if (chain.Count != 1) throw new CryptographicException();
            var simple = Marshal.PtrToStructure<SimpleChain>(Marshal.ReadIntPtr(chain.Chains));
            if (simple.Count != 3) throw new CryptographicException();
            for (int i = 0; i < 3; i++)
            {
                var element = Marshal.PtrToStructure<ChainElement>(Marshal.ReadIntPtr(simple.Elements, i * IntPtr.Size));
                var context = Marshal.PtrToStructure<CertificateContext>(element.Certificate);
                byte[] raw = new byte[context.Length]; Marshal.Copy(context.Bytes, raw, 0, raw.Length);
                using var certificate = X509CertificateLoader.LoadCertificate(raw);
                if (i == 0)
                {
                    if (certificate.Thumbprint != _leafPin || !certificate.GetNameInfo(X509NameType.SimpleName, false)
                        .Equals(_publisher, StringComparison.OrdinalIgnoreCase)) throw new CryptographicException();
                }
                else if (certificate.GetCertHashString(HashAlgorithmName.SHA256) != (i == 1 ? _issuerPin : _rootPin))
                    throw new CryptographicException();
            }
        }

        private static int CheckPolicy(IntPtr chain, int policy, IntPtr extra)
        {
            if (chain == IntPtr.Zero) return PolicyFailure;
            var parameters = new PolicyParameters { Size = (uint)Marshal.SizeOf<PolicyParameters>(), Extra = extra };
            var status = new PolicyStatus { Size = (uint)Marshal.SizeOf<PolicyStatus>() };
            if (!CertVerifyCertificateChainPolicy(new IntPtr(policy), chain, ref parameters, ref status)) return PolicyFailure;
            return unchecked((int)status.Error);
        }
        private IntPtr Alloc<T>(T value) where T : struct
        {
            IntPtr pointer = Marshal.AllocCoTaskMem(Marshal.SizeOf<T>()); _allocations.Add(pointer);
            Marshal.StructureToPtr(value, pointer, false); return pointer;
        }
        public void Dispose()
        {
            foreach (var engine in _engines) CertFreeCertificateChainEngine(engine);
            foreach (var store in _stores) _ = CertCloseStore(store, 0);
            foreach (var pointer in _allocations) Marshal.FreeCoTaskMem(pointer);
            _engines.Clear(); _stores.Clear(); _allocations.Clear();
            GC.KeepAlive(_callback);
        }

        private sealed class NativeValue<T> : IDisposable where T : struct
        {
            internal IntPtr Pointer { get; } = Marshal.AllocCoTaskMem(Marshal.SizeOf<T>());
            internal NativeValue(T value) => Marshal.StructureToPtr(value, Pointer, false);
            public void Dispose() => Marshal.FreeCoTaskMem(Pointer);
        }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate int ChainCallback(IntPtr provider, uint error, uint policy, uint count, IntPtr signers, IntPtr argument);
        [StructLayout(LayoutKind.Sequential)] private struct ChainPolicyData { internal uint Size; internal IntPtr Signer, Timestamp, Callback, Argument; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainCreateInfo { internal uint Size; internal IntPtr Engine, Parameters; internal uint Flags; internal IntPtr Reserved; }
        [StructLayout(LayoutKind.Sequential)] private struct Usage { internal uint Count; internal IntPtr Oids; }
        [StructLayout(LayoutKind.Sequential)] private struct UsageMatch { internal uint Type; internal Usage Usage; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainParameters { internal uint Size; internal UsageMatch Usage, Issuance; internal uint Timeout, FreshnessCheck, Freshness; internal IntPtr Resync, Strong; internal uint StrongFlags; }
        [StructLayout(LayoutKind.Sequential)] private struct EngineConfig { internal uint Size; internal IntPtr RestrictedRoot, RestrictedTrust, RestrictedOther; internal uint AdditionalCount; internal IntPtr Additional; internal uint Flags, Timeout, Maximum, Cycle; internal IntPtr ExclusiveRoot, ExclusivePeople; internal uint ExclusiveFlags; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainSigner { internal uint Size; internal IntPtr Chain; internal uint Type; internal IntPtr MessageSigner; internal uint Error, CounterCount; internal IntPtr Counters; }
        [StructLayout(LayoutKind.Sequential)] private struct PolicyParameters { internal uint Size, Flags; internal IntPtr Extra; }
        [StructLayout(LayoutKind.Sequential)] private struct PolicyStatus { internal uint Size, Error; internal int Chain, Element; internal IntPtr Extra; }
        [StructLayout(LayoutKind.Sequential)] private struct AuthExtra { internal uint Size, RegistryPolicy; internal IntPtr Signer; }
        [StructLayout(LayoutKind.Sequential)] private struct TsExtra { internal uint Size, RegistryPolicy, Commercial; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainContext { internal uint Size, Error, Info, Count; internal IntPtr Chains; }
        [StructLayout(LayoutKind.Sequential)] private struct SimpleChain { internal uint Size, Error, Info, Count; internal IntPtr Elements; }
        [StructLayout(LayoutKind.Sequential)] private struct ChainElement { internal uint Size; internal IntPtr Certificate; }
        [StructLayout(LayoutKind.Sequential)] private struct CertificateContext { internal uint Encoding; internal IntPtr Bytes; internal int Length; internal IntPtr Info, Store; }
        [DllImport("crypt32.dll", SetLastError = true)] private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr crypt, uint flags, IntPtr parameter);
        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CertAddEncodedCertificateToStore(IntPtr store, uint encoding, byte[] bytes, uint length, uint disposition, IntPtr context);
        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CertAddEncodedCRLToStore(IntPtr store, uint encoding, byte[] bytes, uint length, uint disposition, IntPtr context);
        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CertCreateCertificateChainEngine(ref EngineConfig config, out IntPtr engine);
        [DllImport("crypt32.dll")] private static extern void CertFreeCertificateChainEngine(IntPtr engine);
        [DllImport("crypt32.dll")] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CertCloseStore(IntPtr store, uint flags);
        [DllImport("crypt32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain, ref PolicyParameters parameters, ref PolicyStatus status);
    }
}
