using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using Hal9000.Peb.Authenticode;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class PreTrustNativeTests
{
    [Fact]
    public void AlreadyTrustedPublicExecutable_PassesBothWindowsVerificationPaths()
    {
        // Read the signed Microsoft .NET host from the default x64 Windows installation.
        string path = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        string[] before = StoreInventory();
        AuthenticodeIdentity existing = AuthenticodeVerifier.Verify(path);
#pragma warning disable SYSLIB0057
        using var extracted = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
        using var certificate = X509CertificateLoader.LoadCertificate(extracted.GetRawCertData());
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        Assert.True(chain.Build(certificate));
        Assert.Equal(3, chain.ChainElements.Count);
        var root = chain.ChainElements[2].Certificate;
        var issuer = chain.ChainElements[1].Certificate;
        var pinned = AuthenticodeVerifier.VerifyWithPinnedHierarchy(path, existing.Thumbprint, existing.Publisher,
            root, root.GetCertHashString(HashAlgorithmName.SHA256), issuer, issuer.GetCertHashString(HashAlgorithmName.SHA256));
        Assert.Equal(existing.Thumbprint, pinned.Thumbprint);
        Assert.Equal(before, StoreInventory());
    }
    [Fact]
    public void UntrustedSyntheticHierarchy_VerifiesWithoutStoreProvisioning()
    {
        string[] before = StoreInventory();
        using var fixture = new SignedFixture();
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.Verify(fixture.Path));
        var result = fixture.Verify();
        Assert.Equal(fixture.Leaf.Thumbprint, result.Thumbprint);
        Assert.True(result.HasRfc3161Timestamp);
        Assert.Equal(before, StoreInventory());
    }

    [Theory]
    [InlineData("Setup")]
    [InlineData("Installer")]
    public void ModifiedExecutable_IsRejected(string component)
    {
        using var fixture = new SignedFixture();
        string path = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(fixture.Path)!, component + ".exe");
        File.Copy(fixture.Path, path);
        byte[] bytes = File.ReadAllBytes(path); bytes[1024] ^= 1; File.WriteAllBytes(path, bytes);
        Assert.Throws<AuthenticodeVerificationException>(() => fixture.Verify(path));
    }

    [Theory]
    [InlineData("leaf")]
    [InlineData("publisher")]
    [InlineData("issuer")]
    [InlineData("root")]
    public void SubstitutedIdentityOrHierarchy_IsRejected(string part)
    {
        using var fixture = new SignedFixture();
        using var other = new SignedFixture();
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.VerifyPinnedFixture(fixture.Path,
            part == "leaf" ? other.Leaf.Thumbprint : fixture.Leaf.Thumbprint,
            part == "publisher" ? "Other publisher" : "Synthetic PEB Publisher",
            part == "root" ? other.Root : fixture.Root,
            part == "issuer" ? other.Issuer : fixture.Issuer, fixture.Root, fixture.Crls));
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("wrong-imprint")]
    [InlineData("untrusted-tsa")]
    [InlineData("sha1")]
    [InlineData("sha1-imprint")]
    [InlineData("sha1-ts-signature")]
    [InlineData("revoked-leaf")]
    [InlineData("revoked-issuer")]
    [InlineData("revoked-tsa")]
    [InlineData("no-crl")]
    [InlineData("expired-crl")]
    public void CryptographicRefusals_FailBeforeAnyPersistentTrustChange(string fault)
    {
        string[] before = StoreInventory();
        using var fixture = new SignedFixture(fault);
        Assert.Throws<AuthenticodeVerificationException>(() => fixture.Verify());
        Assert.Equal(before, StoreInventory());
    }

    [Fact]
    public void PublicHierarchyMustMatchIndependentPins()
    {
        using var fixture = new SignedFixture();
        using var root = X509CertificateLoader.LoadCertificate(fixture.Root.RawData);
        using var issuer = X509CertificateLoader.LoadCertificate(fixture.Issuer.RawData);
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.VerifyWithPinnedHierarchy(
            fixture.Path, fixture.Leaf.Thumbprint, "Synthetic PEB Publisher", root, new string('A', 64), issuer,
            issuer.GetCertHashString(HashAlgorithmName.SHA256)));
    }

    [Fact]
    public void ValidTimestampPreservesExpiredLeafLifetimeSemantics()
    {
        using var fixture = new SignedFixture("expired-leaf");
        var identity = fixture.Verify();
        Assert.True(identity.SignerNotAfter < DateTimeOffset.UtcNow);
        Assert.True(identity.HasRfc3161Timestamp);
    }

    private static string[] StoreInventory([System.Runtime.CompilerServices.CallerMemberName] string test = "")
    {
        var result = new List<string>();
        foreach (StoreLocation location in new[] { StoreLocation.CurrentUser, StoreLocation.LocalMachine })
        foreach (StoreName name in new[] { StoreName.Root, StoreName.CertificateAuthority, StoreName.TrustedPublisher, StoreName.Disallowed, StoreName.My })
        {
            using var store = new X509Store(name, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            foreach (var certificate in store.Certificates)
            { using (certificate) result.Add(location + "/" + name + "/" + certificate.GetCertHashString(HashAlgorithmName.SHA256)); }
        }
        string[] sorted = result.Order(StringComparer.Ordinal).ToArray();
        string? evidence = Environment.GetEnvironmentVariable("PEB_TEST_PUBLIC_EVIDENCE");
        if (!string.IsNullOrEmpty(evidence))
        {
            string snapshots = System.IO.Path.Combine(evidence, "certificate-store-observations"); Directory.CreateDirectory(snapshots);
            File.WriteAllText(System.IO.Path.Combine(snapshots, Guid.NewGuid().ToString("N") + ".json"),
                System.Text.Json.JsonSerializer.Serialize(new { Test = test, Utc = DateTimeOffset.UtcNow, Entries = sorted }));
        }
        return sorted;
    }

    // Test-only keys are ephemeral. Files are copies of the test DLL, never release binaries.
    internal sealed class SignedFixture : IDisposable
    {
        private readonly string _directory = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "PEB-pretrust-fixture-" + Guid.NewGuid().ToString("N"));
        internal string Path => System.IO.Path.Combine(_directory, "Synthetic-Setup.dll");
        internal X509Certificate2 Root { get; }
        internal X509Certificate2 Issuer { get; }
        internal X509Certificate2 Leaf { get; }
        internal X509Certificate2 Timestamp { get; }
        internal byte[][] Crls { get; }
        internal SignedFixture(string fault = "")
        {
            Directory.CreateDirectory(_directory);
            Root = Create("Root", true, null);
            Issuer = Create("Issuer", true, Root);
            Leaf = Create("Synthetic PEB Publisher", false, Issuer, expired: fault == "expired-leaf");
            Timestamp = Create("Timestamp", false, Root, timestamp: true);
            Crls = fault == "no-crl" ? [] : [Crl(Root, fault == "revoked-issuer" ? Issuer : fault == "revoked-tsa" ? Timestamp : null, fault == "expired-crl"), Crl(Issuer, fault == "revoked-leaf" ? Leaf : null, fault == "expired-crl")];
            File.Copy(typeof(PreTrustNativeTests).Assembly.Location, Path);
            if (fault == "expired-leaf")
            {
                using var temporary = Create("Synthetic PEB Publisher", false, Issuer);
                SignFixture(Path, temporary, false); // Obtain native SIP indirect data; SignerSignEx refuses an expired leaf.
                byte[] bytes = File.ReadAllBytes(Path);
                int pe = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(0x3c)); int optional = pe + 24;
                int security = optional + (BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(optional)) == 0x20b ? 112 : 96) + 32;
                int offset = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(security));
                var existing = new SignedCms(); existing.Decode(bytes.AsSpan(offset + 8, BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(offset)) - 8).ToArray());
                var replacement = new SignedCms(existing.ContentInfo);
                replacement.ComputeSignature(new CmsSigner(Leaf) { DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly }, silent: true);
                WriteSignature(Path, bytes, security, offset, replacement.Encode());
            }
            else SignFixture(Path, Leaf, fault == "sha1");
            if (fault != "missing")
            {
                using var untrusted = fault == "untrusted-tsa" ? Create("Other TSA", false, null, timestamp: true) : null;
                AddTimestamp(Path, untrusted ?? Timestamp, fault == "wrong-imprint", fault == "expired-leaf", fault);
            }
        }
        internal AuthenticodeIdentity Verify(string? path = null) => AuthenticodeVerifier.VerifyPinnedFixture(path ?? Path, Leaf.Thumbprint,
            "Synthetic PEB Publisher", Root, Issuer, Root, Crls);
        private static X509Certificate2 Create(string name, bool ca, X509Certificate2? issuer, bool timestamp = false, bool expired = false)
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest("CN=" + name + ", O=PEB Synthetic Test " + Guid.NewGuid().ToString("N"), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(ca, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(ca ? X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign : X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            if (!ca) request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
                { new(timestamp ? "1.3.6.1.5.5.7.3.8" : "1.3.6.1.5.5.7.3.3") }, timestamp));
            if (issuer is null) return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
            using var certificate = request.Create(issuer, DateTimeOffset.UtcNow.AddHours(-12),
                expired ? DateTimeOffset.UtcNow.AddMinutes(-1) : new DateTimeOffset(issuer.NotAfter.ToUniversalTime()).AddMinutes(-1), RandomNumberGenerator.GetBytes(16));
            return certificate.CopyWithPrivateKey(key);
        }
        private static byte[] Crl(X509Certificate2 issuer, X509Certificate2? revoked, bool expired)
        {
            var builder = new CertificateRevocationListBuilder();
            if (revoked is not null) builder.AddEntry(revoked, DateTimeOffset.UtcNow.AddHours(-1), X509RevocationReason.KeyCompromise);
            return builder.Build(issuer, new BigInteger(1), DateTimeOffset.UtcNow.AddHours(expired ? -1 : 2),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1, DateTimeOffset.UtcNow.AddHours(-2));
        }

        private static void SignFixture(string path, X509Certificate2 certificate, bool sha1)
        {
            var allocations = new List<IntPtr>();
            IntPtr Alloc<T>(T value) where T : struct
            {
                IntPtr pointer = Marshal.AllocHGlobal(Marshal.SizeOf<T>()); allocations.Add(pointer);
                Marshal.StructureToPtr(value, pointer, false); return pointer;
            }
            IntPtr fileName = Marshal.StringToHGlobalUni(path); allocations.Add(fileName);
            IntPtr context = IntPtr.Zero;
            try
            {
                var subject = new SubjectInfo { Size = (uint)Marshal.SizeOf<SubjectInfo>(), Index = Alloc(0), Choice = 1,
                    File = Alloc(new FileInfoNative { Size = (uint)Marshal.SizeOf<FileInfoNative>(), Name = fileName }) };
                var cert = new SignerCert { Size = (uint)Marshal.SizeOf<SignerCert>(), Choice = 2,
                    StoreInfo = Alloc(new CertStoreInfo { Size = (uint)Marshal.SizeOf<CertStoreInfo>(), Certificate = certificate.Handle, Policy = 2 }) };
                var signature = new SignatureInfo { Size = (uint)Marshal.SizeOf<SignatureInfo>(), Algorithm = sha1 ? 0x8004u : 0x800cu };
                int error = SignerSignEx(0, ref subject, ref cert, ref signature, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, IntPtr.Zero, out context);
                if (error != 0) throw new CryptographicException(error);
            }
            finally
            {
                if (context != IntPtr.Zero) _ = SignerFreeSignerContext(context);
                foreach (IntPtr pointer in allocations) Marshal.FreeHGlobal(pointer);
            }
        }

        private static void AddTimestamp(string path, X509Certificate2 tsa, bool wrongImprint, bool beforeExpiry, string fault)
        {
            byte[] bytes = File.ReadAllBytes(path);
            int pe = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(0x3c));
            int optional = pe + 24;
            int security = optional + (BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(optional)) == 0x20b ? 112 : 96) + 32;
            int offset = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(security));
            int length = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(offset));
            var cms = new SignedCms(); cms.Decode(bytes.AsSpan(offset + 8, length - 8).ToArray());
            byte[] imprint = fault == "sha1-imprint" ? SHA1.HashData(cms.SignerInfos[0].GetSignature()) : SHA256.HashData(cms.SignerInfos[0].GetSignature());
            if (wrongImprint) imprint[0] ^= 1;
            var info = new Rfc3161TimestampTokenInfo(new Oid("1.2.3.4.1"), new Oid(fault == "sha1-imprint" ? "1.3.14.3.2.26" : "2.16.840.1.101.3.4.2.1"),
                imprint, new byte[] { 1 }, DateTimeOffset.UtcNow.AddSeconds(beforeExpiry ? -120 : -1));
            var timestamp = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info.Encode()));
            var signer = new CmsSigner(tsa) { DigestAlgorithm = new Oid(fault == "sha1-ts-signature" ? "1.3.14.3.2.26" : "2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly };
            timestamp.ComputeSignature(signer, silent: true);
            cms.SignerInfos[0].AddUnsignedAttribute(new AsnEncodedData(new Oid("1.3.6.1.4.1.311.3.3.1"), timestamp.Encode()));
            WriteSignature(path, bytes, security, offset, cms.Encode());
        }
        private static void WriteSignature(string path, byte[] bytes, int security, int offset, byte[] encoded)
        {
            int padded = (encoded.Length + 8 + 7) & ~7;
            Array.Resize(ref bytes, offset + padded);
            bytes.AsSpan(offset).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(security + 4), padded);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(offset), encoded.Length + 8);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset + 4), 0x200);
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(offset + 6), 2);
            encoded.CopyTo(bytes.AsSpan(offset + 8));
            File.WriteAllBytes(path, bytes);
        }
        public void Dispose()
        {
            string? evidence = Environment.GetEnvironmentVariable("PEB_TEST_PUBLIC_EVIDENCE");
            if (!string.IsNullOrEmpty(evidence))
            {
                string target = System.IO.Path.Combine(evidence, "public-synthetic-fixtures", System.IO.Path.GetFileName(_directory));
                Directory.CreateDirectory(target);
                foreach (string file in Directory.EnumerateFiles(_directory, "*", SearchOption.AllDirectories))
                {
                    string destination = System.IO.Path.Combine(target, System.IO.Path.GetRelativePath(_directory, file));
                    Directory.CreateDirectory(System.IO.Path.GetDirectoryName(destination)!); File.Copy(file, destination);
                }
                File.WriteAllBytes(System.IO.Path.Combine(target, "root.cer"), Root.RawData);
                File.WriteAllBytes(System.IO.Path.Combine(target, "issuer.cer"), Issuer.RawData);
                File.WriteAllBytes(System.IO.Path.Combine(target, "leaf.cer"), Leaf.RawData);
                File.WriteAllBytes(System.IO.Path.Combine(target, "timestamp.cer"), Timestamp.RawData);
                for (int i = 0; i < Crls.Length; i++) File.WriteAllBytes(System.IO.Path.Combine(target, $"revocation-{i}.crl"), Crls[i]);
                File.WriteAllText(System.IO.Path.Combine(target, "identity.json"), System.Text.Json.JsonSerializer.Serialize(new
                {
                    Scope = "Ephemeral synthetic signing only; no private keys exported; not a release artifact",
                    LeafPin = Leaf.Thumbprint, Publisher = "Synthetic PEB Publisher", RootSha256 = Root.GetCertHashString(HashAlgorithmName.SHA256),
                    IssuerSha256 = Issuer.GetCertHashString(HashAlgorithmName.SHA256), TimestampLeaf = Timestamp.Thumbprint,
                    Note = "CRLs and certificates have short test validity. Recreate fixtures with the retained driver for later verification."
                }));
            }
            Leaf.Dispose(); Timestamp.Dispose(); Issuer.Dispose(); Root.Dispose();
            Directory.Delete(_directory, recursive: true);
        }
        [StructLayout(LayoutKind.Sequential)] private struct FileInfoNative { internal uint Size; internal IntPtr Name, Handle; }
        [StructLayout(LayoutKind.Sequential)] private struct SubjectInfo { internal uint Size; internal IntPtr Index; internal uint Choice; internal IntPtr File; }
        [StructLayout(LayoutKind.Sequential)] private struct CertStoreInfo { internal uint Size; internal IntPtr Certificate; internal uint Policy; internal IntPtr Store; }
        [StructLayout(LayoutKind.Sequential)] private struct SignerCert { internal uint Size, Choice; internal IntPtr StoreInfo, Window; }
        [StructLayout(LayoutKind.Sequential)] private struct SignatureInfo { internal uint Size, Algorithm, AttributeChoice; internal IntPtr Attribute, Authenticated, Unauthenticated; }
        [DllImport("mssign32.dll", CharSet = CharSet.Unicode)] private static extern int SignerSignEx(uint flags, ref SubjectInfo subject, ref SignerCert certificate, ref SignatureInfo signature, IntPtr provider, IntPtr timestamp, IntPtr request, IntPtr sip, out IntPtr context);
        [DllImport("mssign32.dll")] private static extern int SignerFreeSignerContext(IntPtr context);
    }
}
