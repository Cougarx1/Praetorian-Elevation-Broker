using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class TrustReferenceTests
{
    private static string Document => JsonSerializer.Serialize(new {
        schemaVersion = 1, referenceVersion = "2026-10-16.1", publisher = "Praetorian Systems",
        root = new { name = TrustReference.RootName, sha256Der = SetupPolicy.RootHash, store = "LocalMachine/Root" },
        issuer = new { name = TrustReference.IssuerName, sha256Der = SetupPolicy.IssuerHash, store = "LocalMachine/CA" }
    });

    private sealed class ResponseHandler(Func<HttpRequestMessage, HttpResponseMessage> reply) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(TrustReference.DocumentUrl, request.RequestUri!.AbsoluteUri);
            Assert.Equal("https", request.RequestUri.Scheme);
            var response = reply(request); response.RequestMessage ??= request;
            return Task.FromResult(response);
        }
    }
    private static HttpClient Client(string document, HttpStatusCode code = HttpStatusCode.OK) =>
        new(new ResponseHandler(_ => new(code) { Content = new StringContent(document) }));

    [Fact]
    public async Task CorrectIndependentReferenceAllowsExplicitConsentWithoutTextEntry()
    {
        using var client = Client(Document);
        await TrustReference.VerifyAsync(client);
        SetupPolicy.RequireAuthorizations(new("test", true, true, null, true), true, true, true);
    }

    [Theory]
    [InlineData("root")]
    [InlineData("issuer")]
    [InlineData("publisher")]
    [InlineData("version")]
    [InlineData("store")]
    public async Task MismatchedReferenceCannotAuthorizeTrust(string change)
    {
        string bad = change switch {
            "root" => Document.Replace(SetupPolicy.RootHash, new string('0', 64)),
            "issuer" => Document.Replace(SetupPolicy.IssuerHash, SetupPolicy.RootHash),
            "publisher" => Document.Replace("Praetorian Systems\"", "Other Publisher\""),
            "version" => Document.Replace("2026-10-16.1", "unknown"),
            _ => Document.Replace("LocalMachine/Root", "CurrentUser/Root")
        };
        using var client = Client(bad);
        await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
    }

    [Theory]
    [InlineData(302)]
    [InlineData(403)]
    [InlineData(404)]
    [InlineData(500)]
    public async Task UnavailableOrRedirectedReferenceFailsClosed(int status)
    {
        using var client = Client(Document, (HttpStatusCode)status);
        await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
    }

    [Fact]
    public async Task ChangedResponseOriginIsRejected()
    {
        using var client = new HttpClient(new ResponseHandler(_ => new(HttpStatusCode.OK) {
            Content = new StringContent(Document), RequestMessage = new(HttpMethod.Get, "https://example.invalid/v1.json") }));
        await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
    }

    [Theory]
    [InlineData("not-json-sensitive-test-content")]
    [InlineData("{\"schemaVersion\":1,\"schemaVersion\":1}")]
    [InlineData("[]")]
    public async Task InvalidDocumentIsRejectedWithoutEchoingResponse(string value)
    {
        using var client = Client(value);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
        Assert.DoesNotContain(value, SetupFailure.Describe("independent trust authentication", error));
    }

    [Fact]
    public async Task OversizedDocumentIsRejected()
    {
        using var client = Client(new string(' ', TrustReference.MaximumBytes + 1) + Document);
        await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
    }

    [Fact]
    public async Task NetworkOrTlsFailureIsSafeAndDoesNotEchoException()
    {
        using var client = new HttpClient(new ResponseHandler(_ => throw new HttpRequestException("sensitive proxy detail")));
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => TrustReference.VerifyAsync(client));
        Assert.Contains("unavailable or invalid", error.Message);
        Assert.DoesNotContain("sensitive proxy detail", error.Message);
    }

    [Fact]
    public void DeclinedTrustAndMissingAuthenticationEachBlockTheMutationBoundary()
    {
        foreach (var (authenticated, consent) in new[] { (true, false), (false, true), (false, false) })
            Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireAuthorizations(
                new("test", false, true, null, authenticated), true, true, consent));
        SetupPolicy.RequireAuthorizations(new("existing", false, false, null), true, true, false);
    }

    private static X509Certificate2 Certificate(string name)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadCertificate(generated.Export(X509ContentType.Cert));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WrongBundledRootOrIssuerRejected(bool root)
    {
        using var wrong = Certificate(root ? TrustReference.RootName : TrustReference.IssuerName);
        Assert.Throws<InvalidOperationException>(() => TrustReference.Describe(wrong,
            root ? SetupPolicy.RootHash : SetupPolicy.IssuerHash, root ? TrustReference.RootName : TrustReference.IssuerName, "test"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ExistingExactCertificateIsRetainedButSameNameConflictIsNeverAccepted(bool root)
    {
        string name = root ? TrustReference.RootName : TrustReference.IssuerName;
        using var correct = Certificate(name);
        using var conflict = Certificate(name);
        using var unrelated = Certificate("Unrelated fixture CA");
        Assert.False(TrustReference.IsPresentWithoutConflict([unrelated], correct));
        Assert.True(TrustReference.IsPresentWithoutConflict([unrelated, correct], correct));
        Assert.Throws<InvalidOperationException>(() => TrustReference.IsPresentWithoutConflict([conflict], correct));
        Assert.Throws<InvalidOperationException>(() => TrustReference.IsPresentWithoutConflict([correct, conflict], correct));
    }
}
