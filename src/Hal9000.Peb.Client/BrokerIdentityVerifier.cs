using System.IO.Pipes;
using System.Runtime.InteropServices;
using Hal9000.Peb.Authenticode;
using Microsoft.Win32.SafeHandles;

namespace Hal9000.Peb.Client;

internal static class BrokerIdentityVerifier
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    internal static void Verify(NamedPipeClientStream pipe, BrokerAuthenticationMode mode)
    {
        if (mode == BrokerAuthenticationMode.ExplicitDevelopment)
        {
            Console.Error.WriteLine(
                "[client] Explicit development broker-authentication mode: no production identity assertion is made.");
            return;
        }

        string clientPath = Environment.ProcessPath
            ?? throw new InvalidOperationException("Cannot resolve the client executable path.");
        string clientThumbprint = AuthenticodeVerifier.Verify(clientPath).Thumbprint;

        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint serverPid))
            throw new InvalidOperationException(
                $"Cannot resolve broker process (Win32={Marshal.GetLastWin32Error()}).");
        string serverPath = GetProcessPath(serverPid)
            ?? throw new InvalidOperationException("Cannot resolve broker executable path.");
        if (!IsExpectedProductionCorePath(serverPath))
            throw new InvalidOperationException(
                $"Broker path is outside the protected production tree: '{serverPath}'.");
        string brokerThumbprint = AuthenticodeVerifier.Verify(serverPath).Thumbprint;
        if (!string.Equals(clientThumbprint, brokerThumbprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Broker Authenticode identity does not match the signed client release.");
    }

    internal static bool IsExpectedProductionCorePath(string path)
    {
        string full = Path.GetFullPath(path);
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB")
            .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return full.StartsWith(root, StringComparison.OrdinalIgnoreCase) &&
               Path.GetFileName(full).Equals("Hal9000.Peb.Core.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetProcessPath(uint pid)
    {
        IntPtr process = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (process == IntPtr.Zero) return null;
        try
        {
            var buffer = new char[4096];
            uint size = (uint)buffer.Length;
            return QueryFullProcessImageNameW(process, 0, buffer, ref size)
                ? new string(buffer, 0, (int)size) : null;
        }
        finally { CloseHandle(process); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, char[] path, ref uint size);
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
