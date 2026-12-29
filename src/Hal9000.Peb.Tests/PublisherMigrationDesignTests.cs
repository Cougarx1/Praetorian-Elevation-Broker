using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Hal9000.Peb.Authenticode;
using Xunit;

namespace Hal9000.Peb.Tests;

// Design experiments only. No production transition allowlist or certificate is installed.
public sealed class PublisherMigrationDesignTests
{
    private const string OldPin = "0123456789ABCDEF0123456789ABCDEF01234567";
    private const string NewPin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private const string Sha256 = "2.16.840.1.101.3.4.2.1";

    [Fact]
    public void SyntheticCertificateExposesProfessionalNameWithoutInventorySuffix()
    {
        using var key = RSA.Create(2048); // Ephemeral synthetic key; never persisted/exported.
        var request = new CertificateRequest("CN=Praetorian Systems, O=Praetorian Systems", key,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new("1.3.6.1.5.5.7.3.3") }, false));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddHours(1));
        Assert.Equal("Praetorian Systems", certificate.GetNameInfo(X509NameType.SimpleName, false));
        Assert.Contains("O=Praetorian Systems", certificate.Subject);
        Assert.Contains(certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single().EnhancedKeyUsages.Cast<Oid>(),
            oid => oid.Value == "1.3.6.1.5.5.7.3.3");
    }

    [Theory]
    [InlineData("old", OldPin, "Praetorian Systems PEB Code Signing 01", true)]
    [InlineData("new", NewPin, "Praetorian Systems", true)]
    [InlineData("old", NewPin, "Praetorian Systems", false)]
    [InlineData("new", OldPin, "Praetorian Systems PEB Code Signing 01", false)]
    [InlineData("new", OldPin, "Praetorian Systems", false)]
    [InlineData("new", NewPin, "Other publisher", false)]
    [InlineData("new", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "Praetorian Systems", false)]
    public void SeparatePredecessorAndSuccessorContractsRejectCrossedOrUnapprovedIdentities(
        string role, string actualPin, string actualName, bool accepted)
    {
        // Synthetic roles exercise validation independently of the exact shipping pins.
        string pin = role == "old" ? OldPin : NewPin;
        string publisher = role == "old" ? "Praetorian Systems PEB Code Signing 01" : "Praetorian Systems";
        var evidence = new AuthenticodeVerifier.AuthenticodeEvidence(0, actualPin, actualName,
            Sha256, Sha256, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddYears(1), true);
        var error = Record.Exception(() => AuthenticodeVerifier.ValidateEvidence(evidence, "synthetic.exe", pin, publisher));
        Assert.Equal(accepted, error is null);
    }
}
