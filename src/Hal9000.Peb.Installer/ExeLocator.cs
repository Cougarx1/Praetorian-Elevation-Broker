namespace Hal9000.Peb.Installer;

/// <summary>
/// Locates the Core and Helper executables relative to the installer's own binary. Mirrors the
/// same adjacent-first / dev-build-tree-second pattern already used by
/// <c>Hal9000.Peb.Core.WpfApproval</c> and <c>Hal9000.Peb.Helper.ApprovalLauncher</c> to find
/// <c>Hal9000.Peb.ApprovalUi.exe</c>, so a single-folder publish and a dev build both work.
/// </summary>
internal static class ExeLocator
{
    internal static string LocateCoreExe(string? root = null) =>
        root is null ? Locate("Hal9000.Peb.Core", "Hal9000.Peb.Core.exe") :
        LocateAdjacent(root, "Hal9000.Peb.Core.exe");

    internal static string LocateHelperExe(string? root = null) =>
        root is null ? Locate("Hal9000.Peb.Helper", "Hal9000.Peb.Helper.exe") :
        LocateAdjacent(root, "Hal9000.Peb.Helper.exe");

    /// <summary>
    /// The Claude Code Bridge is an optional component -- not every install registers it as a
    /// client, so this returns <see langword="null"/> instead of throwing when it isn't present.
    /// </summary>
    internal static string? LocateBridgeExeOrNull() =>
        TryLocate("Hal9000.Peb.ClaudeCodeBridge", "Hal9000.Peb.ClaudeCodeBridge.exe");

    internal static string? LocateBridgeExeOrNull(string root)
    {
        string path = Path.Combine(root, "Hal9000.Peb.ClaudeCodeBridge.exe");
        return File.Exists(path) ? path : null;
    }

    private static string LocateAdjacent(string root, string name)
    {
        string path = Path.Combine(root, name);
        return File.Exists(path) ? path : throw new FileNotFoundException($"'{name}' is missing from '{root}'.", path);
    }

    /// <summary>
    /// Locates the generic config template (<c>peb-config.template.json</c>) that seeds
    /// <c>%ProgramData%\HAL9000PEB\peb-config.json</c> on first install. Same adjacent-first /
    /// dev-tree-second resolution as the executables, so a single-folder publish and a dev build
    /// both work without any per-machine path edits.
    /// </summary>
    internal static string? LocateConfigTemplateOrNull()
    {
        const string fileName = "peb-config.template.json";

        // 1. Adjacent to the installer's own exe (single-folder publish layout).
        string adjacent = Path.Combine(AppContext.BaseDirectory, fileName);
        if (File.Exists(adjacent)) return adjacent;

        // 2. Dev-build tree: installer lives at .../src/Hal9000.Peb.Installer/bin/{cfg}/net10.0-windows/.
        //    Walk up 5 levels to reach the repo root, then into internal-build/.
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 5 && dir?.Parent is not null; i++) dir = dir.Parent;

        if (dir is not null)
        {
            string candidate = Path.Combine(dir.FullName, "internal-build", fileName);
            if (File.Exists(candidate)) return candidate;
        }

        return null;
    }

    internal static string? LocateConfigTemplateOrNull(string root)
    {
        string path = Path.Combine(root, "peb-config.template.json");
        return File.Exists(path) ? path : null;
    }

    private static string? TryLocate(string projectDirName, string exeName)
    {
        try
        {
            return Locate(projectDirName, exeName);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    private static string Locate(string projectDirName, string exeName)
    {
        // 1. Adjacent to the installer's own exe (publish / single-folder layout).
        string adjacent = Path.Combine(AppContext.BaseDirectory, exeName);
        if (File.Exists(adjacent)) return adjacent;

        // 2. Dev-build: installer lives at …/src/Hal9000.Peb.Installer/bin/{cfg}/net10.0-windows/.
        //    Walk up 4 levels to reach …/src/, then enter the sibling project.
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 4 && dir?.Parent is not null; i++) dir = dir.Parent;

        if (dir is not null)
        {
            foreach (string cfg in new[] { "Release", "Debug" })
            {
                string candidate = Path.Combine(dir.FullName, projectDirName, "bin", cfg, "net10.0-windows", exeName);
                if (File.Exists(candidate)) return candidate;
            }
        }

        throw new FileNotFoundException(
            $"'{exeName}' not found adjacent to the installer or in the dev-build tree. " +
            "Run 'dotnet build HAL9000.PEB.sln -c Release' first.",
            adjacent);
    }
}
