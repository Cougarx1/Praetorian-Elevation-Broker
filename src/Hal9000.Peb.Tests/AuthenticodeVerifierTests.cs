using Hal9000.Peb.Authenticode;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class AuthenticodeVerifierTests
{
    private const string Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";
    private const string Sha256Oid = "2.16.840.1.101.3.4.2.1";

    [Fact]
    public void ValidCurrentTimestampedCertificate_IsAccepted()
    {
        AuthenticodeIdentity identity = AuthenticodeVerifier.ValidateEvidence(
            ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)), "current.exe", Thumbprint, "PEB Owner");

        Assert.Equal(Thumbprint, identity.Thumbprint);
        Assert.Equal("PEB Owner", identity.Publisher);
        Assert.True(identity.HasRfc3161Timestamp);
    }

    [Fact]
    public void ValidTimestampedSignature_RemainsValidAfterLeafExpiration()
    {
        AuthenticodeIdentity identity = AuthenticodeVerifier.ValidateEvidence(
            ValidEvidence(DateTimeOffset.UtcNow.AddYears(-1)), "archived.exe");

        Assert.True(identity.SignerNotAfter < DateTimeOffset.UtcNow);
        Assert.True(identity.HasRfc3161Timestamp);
    }

    [Theory]
    [InlineData(unchecked((int)0x800B0101), "expired-without-timestamp.exe")]
    [InlineData(unchecked((int)0x800B0109), "untrusted-root.exe")]
    [InlineData(unchecked((int)0x80096010), "tampered.exe")]
    [InlineData(unchecked((int)0x800B010C), "revoked.exe")]
    [InlineData(unchecked((int)0x80096005), "malformed-timestamp.exe")]
    public void WindowsTrustFailures_FailClosed(int trustStatus, string path)
    {
        var evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)) with { TrustStatus = trustStatus };

        AuthenticodeVerificationException exception = Assert.Throws<AuthenticodeVerificationException>(
            () => AuthenticodeVerifier.ValidateEvidence(evidence, path));

        Assert.Equal(trustStatus, exception.TrustStatus);
    }

    [Fact]
    public void MissingRfc3161Timestamp_FailsEvenWhenWindowsOtherwiseTrustsCurrentLeaf()
    {
        var evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)) with { HasRfc3161Timestamp = false };
        Assert.Throws<AuthenticodeVerificationException>(
            () => AuthenticodeVerifier.ValidateEvidence(evidence, "not-timestamped.exe"));
    }

    [Fact]
    public void Sha1FileDigest_IsRejected()
    {
        var evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)) with
        {
            FileDigestAlgorithmOid = "1.3.14.3.2.26"
        };
        Assert.Throws<AuthenticodeVerificationException>(
            () => AuthenticodeVerifier.ValidateEvidence(evidence, "sha1.exe"));
    }

    [Fact]
    public void Sha1TimestampDigest_IsRejected()
    {
        var evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)) with
        {
            TimestampDigestAlgorithmOid = "1.3.14.3.2.26"
        };
        Assert.Throws<AuthenticodeVerificationException>(
            () => AuthenticodeVerifier.ValidateEvidence(evidence, "sha1-timestamp.exe"));
    }

    [Fact]
    public void WrongSignerOrPublisher_FailsClosed()
    {
        AuthenticodeVerifier.AuthenticodeEvidence evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1));
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.ValidateEvidence(
            evidence, "wrong-signer.exe", new string('A', 40), "PEB Owner"));
        Assert.Throws<AuthenticodeVerificationException>(() => AuthenticodeVerifier.ValidateEvidence(
            evidence, "wrong-publisher.exe", Thumbprint, "Someone Else"));
    }

    [Fact]
    public void SuccessfulVerification_ExtractsNormalizedSignerIdentity()
    {
        var evidence = ValidEvidence(DateTimeOffset.UtcNow.AddYears(1)) with
        {
            Thumbprint = "01 23 45 67 89 ab cd ef 01 23 45 67 89 ab cd ef 01 23 45 67"
        };

        AuthenticodeIdentity identity = AuthenticodeVerifier.ValidateEvidence(evidence, "identity.exe");
        Assert.Equal(Thumbprint, identity.Thumbprint);
    }

    private static AuthenticodeVerifier.AuthenticodeEvidence ValidEvidence(DateTimeOffset notAfter) => new(
        TrustStatus: 0,
        Thumbprint,
        Publisher: "PEB Owner",
        FileDigestAlgorithmOid: Sha256Oid,
        TimestampDigestAlgorithmOid: Sha256Oid,
        VerificationTime: DateTimeOffset.UtcNow.AddDays(-30),
        SignerNotAfter: notAfter,
        HasRfc3161Timestamp: true);
}
