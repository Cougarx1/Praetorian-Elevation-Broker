using System.IO.Compression;

namespace Praetorian.Peb.Setup;

internal static class BundleReader
{
    internal static void Extract(string zip, SetupManifest manifest, string destination)
    {
        if (SetupPolicy.Hash(zip) != manifest.BundleSha256) throw SetupFailure.Refuse("Bundled package hash mismatch.");
        using var archive = ZipFile.OpenRead(zip);
        if (archive.Entries.Count != manifest.Files.Length || manifest.Files.Select(f => f.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count() != manifest.Files.Length)
            throw SetupFailure.Refuse("Bundle inventory mismatch.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in archive.Entries)
        {
            string relative = SetupPolicy.SafeRelativePath(entry.FullName);
            if (!seen.Add(relative)) throw SetupFailure.Refuse("Duplicate bundled path.");
            var expected = manifest.Files.SingleOrDefault(f => f.Path == relative) ?? throw SetupFailure.Refuse("Unlisted bundle file.");
            if (entry.Length != expected.Bytes) throw SetupFailure.Refuse("Bundle file length mismatch.");
            string path = Path.Combine(destination, relative.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            entry.ExtractToFile(path, overwrite: false);
            if (SetupPolicy.Hash(path) != expected.Sha256) throw SetupFailure.Refuse("Bundle file hash mismatch.");
        }
    }
}
