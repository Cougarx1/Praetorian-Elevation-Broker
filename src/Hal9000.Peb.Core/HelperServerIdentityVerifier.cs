using System.IO.Pipes;
using System.Runtime.InteropServices;
using Hal9000.Peb.Authenticode;

namespace Hal9000.Peb.Core;

/// <summary>
/// Authenticates the privileged Helper at every production control-pipe connection. A pipe name
/// alone is not identity: the server process must be the exact adjacent Helper in the protected
/// production tree and must carry the same trusted Authenticode signer as Core.
/// </summary>
internal static class HelperServerIdentityVerifier
{
    internal static void Verify(NamedPipeClientStream pipe)
    {
        if (!NativeMethods.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid))
            throw new InvalidOperationException(
                $"Cannot resolve Helper process (Win32={Marshal.GetLastWin32Error()}).");
        if (!NativeMethods.TryGetImagePath(serverPid, out string? helperPath) || helperPath is null)
            throw new InvalidOperationException("Cannot resolve Helper executable path.");

        string corePath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve Core executable path.");
        string expectedHelperPath = Path.Combine(AppContext.BaseDirectory, "Hal9000.Peb.Helper.exe");
        if (!IsExpectedHelperPath(corePath, helperPath, expectedHelperPath))
            throw new InvalidOperationException(
                $"Helper path is not the protected adjacent production image: '{helperPath}'.");

        string coreThumbprint = AuthenticodeVerifier.Verify(corePath).Thumbprint;
        string helperThumbprint = AuthenticodeVerifier.Verify(helperPath).Thumbprint;
        if (!string.Equals(coreThumbprint, helperThumbprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Helper Authenticode signer does not match Core.");
    }

    internal static bool IsExpectedHelperPath(
        string corePath,
        string helperPath,
        string expectedHelperPath)
    {
        string core = Path.GetFullPath(corePath);
        string helper = Path.GetFullPath(helperPath);
        string expected = Path.GetFullPath(expectedHelperPath);
        string root = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB")
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

        return core.StartsWith(root, StringComparison.OrdinalIgnoreCase)
            && helper.StartsWith(root, StringComparison.OrdinalIgnoreCase)
            && string.Equals(helper, expected, StringComparison.OrdinalIgnoreCase)
            && string.Equals(
                Path.GetDirectoryName(core),
                Path.GetDirectoryName(helper),
                StringComparison.OrdinalIgnoreCase)
            && string.Equals(
                Path.GetFileName(helper),
                "Hal9000.Peb.Helper.exe",
                StringComparison.OrdinalIgnoreCase);
    }

}
