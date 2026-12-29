using System.Reflection;
using System.Security.Cryptography;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Hal9000.Peb.Installer;

internal static class ReleaseManifestVerifier
{
    internal const string ExternalManifestName = "release-manifest.sha256.json";
    internal const string InstallerName = "Hal9000.Peb.Installer.exe";
    internal const string EmbeddedResourceName = "Hal9000.Peb.ReleaseManifest.json";

    private sealed record Manifest(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("packageVersion")] string PackageVersion,
        [property: JsonPropertyName("sourceCommit")] string SourceCommit,
        [property: JsonPropertyName("build")] BuildMetadata Build,
        [property: JsonPropertyName("files")] List<ManifestEntry> Files);

    private sealed record BuildMetadata(
        [property: JsonPropertyName("sdkVersion")] string SdkVersion,
        [property: JsonPropertyName("dotnetRuntimeVersion")] string DotnetRuntimeVersion,
        [property: JsonPropertyName("runtimePacks")] List<string> RuntimePacks,
        [property: JsonPropertyName("windowsSdkVersion")] string WindowsSdkVersion,
        [property: JsonPropertyName("signToolVersion")] string SignToolVersion,
        [property: JsonPropertyName("targetRid")] string TargetRid,
        [property: JsonPropertyName("architecture")] string Architecture,
        [property: JsonPropertyName("configuration")] string Configuration,
        [property: JsonPropertyName("dependencyLockState")] string DependencyLockState);

    private sealed record ManifestEntry(
        [property: JsonPropertyName("path")] string Path,
        [property: JsonPropertyName("sha256")] string Sha256,
        [property: JsonPropertyName("bytes")] long Bytes,
        [property: JsonPropertyName("productVersion")] string? ProductVersion);

    private static readonly HashSet<string> FirstPartyPayloadNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Hal9000.Peb.Core.exe", "Hal9000.Peb.Helper.exe", "Hal9000.Peb.ApprovalUi.exe",
        "Hal9000.Peb.ClaudeCodeBridge.exe", "Hal9000.Peb.SecureOperations.exe",
        "Hal9000.Peb.Authenticode.dll", "Hal9000.Peb.Client.dll", "Hal9000.Peb.Contracts.dll"
    };

    private static readonly JsonSerializerOptions ManifestJson = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static void Verify(string releaseDirectory, string expectedPackageVersion) =>
        Verify(releaseDirectory, LoadEmbeddedManifest(), expectedPackageVersion);

    internal static void Verify(
        string releaseDirectory,
        ReadOnlySpan<byte> embeddedManifest,
        string expectedPackageVersion)
    {
        string root = Path.GetFullPath(releaseDirectory).TrimEnd(Path.DirectorySeparatorChar) +
                      Path.DirectorySeparatorChar;
        string manifestPath = Path.Combine(root, ExternalManifestName);
        byte[] externalManifest = File.ReadAllBytes(manifestPath);
        if (!CryptographicOperations.FixedTimeEquals(embeddedManifest, externalManifest))
            throw new InvalidOperationException(
                "External release manifest is not byte-identical to the installer-embedded manifest.");

        RejectDuplicateProperties(embeddedManifest);
        Manifest manifest = JsonSerializer.Deserialize<Manifest>(embeddedManifest, ManifestJson)
            ?? throw new InvalidOperationException("Release manifest parsed to null.");
        ValidateMetadata(manifest, expectedPackageVersion);

        string installerPath = Path.Combine(root, InstallerName);
        if (!File.Exists(installerPath))
            throw new InvalidOperationException("Canonical production installer is missing.");

        var listed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ManifestEntry entry in manifest.Files)
        {
            ValidateEntry(entry);
            string normalizedRelative = entry.Path.Replace('/', Path.DirectorySeparatorChar);
            string fullPath = Path.GetFullPath(Path.Combine(root, normalizedRelative));
            if (!fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase) || !listed.Add(fullPath))
                throw new InvalidOperationException($"Invalid or duplicate manifest path '{entry.Path}'.");
            if (fullPath.Equals(installerPath, StringComparison.OrdinalIgnoreCase) ||
                fullPath.Equals(manifestPath, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"Control file '{entry.Path}' must not be a payload entry.");

            var info = new FileInfo(fullPath);
            if (!info.Exists || info.Length != entry.Bytes)
                throw new InvalidOperationException($"Manifest size mismatch for '{entry.Path}'.");
            byte[] expectedHash = Convert.FromHexString(entry.Sha256);
            byte[] actualHash = SHA256.HashData(File.ReadAllBytes(fullPath));
            if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                throw new InvalidOperationException($"Manifest hash mismatch for '{entry.Path}'.");

            if (FirstPartyPayloadNames.Contains(Path.GetFileName(fullPath)))
            {
                string actualVersion = (FileVersionInfo.GetVersionInfo(fullPath).ProductVersion ?? string.Empty)
                    .Split('+', 2)[0];
                if (!manifest.PackageVersion.Equals(entry.ProductVersion, StringComparison.Ordinal) ||
                    !manifest.PackageVersion.Equals(actualVersion, StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        $"First-party payload version mismatch for '{entry.Path}'.");
            }
            else if (entry.ProductVersion is not null)
            {
                throw new InvalidOperationException(
                    $"Non-first-party payload '{entry.Path}' must not assert a product version.");
            }
        }

        string[] actualPayloads = SafeReleaseTree.EnumerateFiles(root)
            .Select(Path.GetFullPath)
            .Where(path => !path.Equals(manifestPath, StringComparison.OrdinalIgnoreCase) &&
                           !path.Equals(installerPath, StringComparison.OrdinalIgnoreCase))
            .ToArray();
        if (actualPayloads.Length != listed.Count || actualPayloads.Any(path => !listed.Contains(path)))
            throw new InvalidOperationException("Release image contains an unlisted or missing payload file.");
    }

    internal static void RequireCanonicalRunningInstaller(string releaseDirectory, string processPath)
    {
        string expected = Path.GetFullPath(Path.Combine(releaseDirectory, InstallerName));
        string actual = Path.GetFullPath(processPath);
        if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(
                $"The executing installer must be the canonical adjacent '{InstallerName}'.");
    }

    internal static byte[] LoadEmbeddedManifest()
    {
        using Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new InvalidOperationException(
                "The production installer does not contain an authenticated embedded release manifest.");
        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    private static void ValidateMetadata(Manifest manifest, string expectedPackageVersion)
    {
        if (manifest.SchemaVersion != 2 ||
            !manifest.PackageVersion.Equals(expectedPackageVersion, StringComparison.Ordinal) ||
            !Version.TryParse(manifest.PackageVersion, out _) ||
            manifest.SourceCommit.Length != 40 ||
            manifest.SourceCommit.Any(character => !Uri.IsHexDigit(character)))
            throw new InvalidOperationException("Release manifest identity metadata is invalid.");

        BuildMetadata build = manifest.Build;
        if (build.SdkVersion != "10.0.405" ||
            build.TargetRid != "win-x64" ||
            build.Architecture != "x64" ||
            build.Configuration != "Release" ||
            build.DependencyLockState != "locked" ||
            string.IsNullOrWhiteSpace(build.DotnetRuntimeVersion) ||
            string.IsNullOrWhiteSpace(build.WindowsSdkVersion) ||
            string.IsNullOrWhiteSpace(build.SignToolVersion) ||
            build.RuntimePacks.Count == 0 ||
            build.RuntimePacks.Any(string.IsNullOrWhiteSpace) ||
            build.RuntimePacks.Distinct(StringComparer.Ordinal).Count() != build.RuntimePacks.Count)
            throw new InvalidOperationException("Release manifest build provenance is invalid.");
    }

    private static void ValidateEntry(ManifestEntry entry)
    {
        if (entry.Bytes < 0 || entry.Path.Length == 0 || entry.Path.Contains('\\') ||
            entry.Path.StartsWith("/", StringComparison.Ordinal) || entry.Path.Contains("//", StringComparison.Ordinal) ||
            entry.Path.Split('/').Any(segment => segment is "" or "." or "..") ||
            entry.Sha256.Length != 64 || entry.Sha256.Any(character =>
                !(character is >= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new InvalidOperationException($"Invalid manifest entry '{entry.Path}'.");
    }

    internal static void RejectDuplicateProperties(ReadOnlySpan<byte> json)
    {
        using JsonDocument document = JsonDocument.Parse(json.ToArray());
        Inspect(document.RootElement);

        static void Inspect(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                        throw new InvalidOperationException(
                            $"Release manifest contains duplicate property '{property.Name}'.");
                    Inspect(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in element.EnumerateArray()) Inspect(item);
            }
        }
    }
}
