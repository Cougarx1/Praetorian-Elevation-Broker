using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace Praetorian.Peb.Setup;

// This public HTTPS origin is independent of the delivered installer. It never supplies
// replacement certificate identities: both the embedded pins and actual DER must match.
internal static class TrustReference
{
    internal const string PageUrl = "https://praetoriansystems.us/peb/trust/";
    internal const string DocumentUrl = PageUrl + "v1.json";
    internal const string RootName = "Praetorian Systems Code Signing Root CA 01";
    internal const string IssuerName = "Praetorian Systems Code Signing Issuing CA 01";
    internal const int MaximumBytes = 16384;

    internal static async Task VerifyAsync()
    {
        // Normal Windows HTTPS hostname/chain validation and revocation are mandatory.
        // Redirects cannot move the independent reference to a different origin.
        using var handler = new HttpClientHandler { AllowAutoRedirect = false, CheckCertificateRevocationList = true };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        await VerifyAsync(client);
    }

    internal static async Task VerifyAsync(HttpClient client)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var response = await client.GetAsync(DocumentUrl, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode != System.Net.HttpStatusCode.OK ||
                response.RequestMessage?.RequestUri?.AbsoluteUri != DocumentUrl ||
                response.Content.Headers.ContentLength > MaximumBytes)
                throw SetupFailure.Refuse("The official trust reference could not be authenticated. No certificate trust was changed. Check access to " + PageUrl + " and retry Check installation.");
            using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
            using var buffer = new MemoryStream();
            byte[] block = new byte[4096];
            int read;
            while ((read = await stream.ReadAsync(block, timeout.Token)) != 0)
            {
                if (buffer.Length + read > MaximumBytes) throw new JsonException();
                buffer.Write(block, 0, read);
            }
            VerifyDocument(buffer.ToArray());
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException or IOException or JsonException)
        {
            // Never retain server content, proxy credentials or arbitrary exception text.
            throw SetupFailure.Refuse("The official trust reference is unavailable or invalid. No certificate trust was changed. Check network access and Windows HTTPS policy for " + PageUrl + "; do not bypass warnings or install certificates manually to continue.");
        }
    }

    internal static void VerifyDocument(byte[] data)
    {
        if (data.Length > MaximumBytes) throw new JsonException();
        using var json = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 8 });
        var root = json.RootElement;
        // Reject duplicate fields rather than selecting one conflicting interpretation.
        RequireUnique(root);
        if (!root.TryGetProperty("schemaVersion", out var schema) || schema.ValueKind != JsonValueKind.Number || !schema.TryGetInt32(out int version) || version != 1 ||
            !Equals(root, "publisher", "Praetorian Systems") || !Equals(root, "referenceVersion", "2026-10-16.1") ||
            !root.TryGetProperty("root", out var ca) || !Matches(ca, RootName, SetupPolicy.RootHash, "LocalMachine/Root") ||
            !root.TryGetProperty("issuer", out var issuer) || !Matches(issuer, IssuerName, SetupPolicy.IssuerHash, "LocalMachine/CA"))
            throw SetupFailure.Refuse("The official trust reference does not match the included Praetorian certificates. No certificate trust was changed. Stop and contact Praetorian Systems.");
    }

    private static bool Equals(JsonElement item, string name, string expected) => item.ValueKind == JsonValueKind.Object &&
        item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() == expected;
    private static bool Matches(JsonElement item, string name, string hash, string store) =>
        Equals(item, "name", name) && Equals(item, "sha256Der", hash) && Equals(item, "store", store);
    private static void RequireUnique(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) throw new JsonException();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in item.EnumerateObject())
        {
            if (!names.Add(property.Name)) throw new JsonException();
            if (property.Value.ValueKind == JsonValueKind.Object) RequireUnique(property.Value);
        }
    }

    internal static CertificateDetails Describe(X509Certificate2 certificate, string expectedHash, string expectedName, string store)
    {
        string hash = Convert.ToHexString(SHA256.HashData(certificate.RawData));
        string name = certificate.GetNameInfo(X509NameType.SimpleName, false);
        if (certificate.HasPrivateKey || hash != expectedHash || name != expectedName)
            throw SetupFailure.Refuse("Included public certificate identity does not match the approved Praetorian hierarchy. No trust was installed.");
        return new(name, hash, store);
    }

    internal static bool IsPresentWithoutConflict(IEnumerable<X509Certificate2> certificates, X509Certificate2 expected)
    {
        bool present = false;
        foreach (var certificate in certificates)
        {
            if (certificate.RawData.AsSpan().SequenceEqual(expected.RawData)) present = true;
            else if (certificate.SubjectName.RawData.AsSpan().SequenceEqual(expected.SubjectName.RawData) ||
                certificate.GetNameInfo(X509NameType.SimpleName, false) == expected.GetNameInfo(X509NameType.SimpleName, false))
                throw SetupFailure.Refuse("A conflicting Praetorian certificate exists in the Windows trust store. No certificates were changed. Ask your administrator to inspect the conflict; setup will not replace it.");
        }
        return present;
    }
}

internal sealed record CertificateDetails(string Name, string Sha256Der, string Destination);
