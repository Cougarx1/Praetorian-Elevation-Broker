namespace Hal9000.Peb.Installer;

internal static class SafeReleaseTree
{
    internal static IReadOnlyList<string> EnumerateFiles(string rootDirectory)
    {
        string root = Path.GetFullPath(rootDirectory);
        var files = new List<string>();
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count != 0)
        {
            string directory = pending.Pop();
            foreach (string entry in Directory.EnumerateFileSystemEntries(directory))
            {
                FileAttributes attributes = File.GetAttributes(entry);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException(
                        $"Release image contains a prohibited reparse point: '{entry}'.");
                if ((attributes & FileAttributes.Directory) != 0) pending.Push(entry);
                else files.Add(entry);
            }
        }
        return files;
    }
}
