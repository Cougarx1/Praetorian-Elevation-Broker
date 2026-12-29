using System.Runtime.InteropServices;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Handles <see cref="ResolveClientImageCommand"/>: a raw "what is the image path of this PID"
/// query, nothing more. This is infrastructure the Helper is allowed to own (review #12) — it
/// does not look at the Client Registry, does not compare against anything, and does not decide
/// allow/deny. Core does all of that once this returns.
/// </summary>
internal static class ClientImageResolver
{
    internal static HelperResult Resolve(ResolveClientImageCommand cmd)
    {
        IntPtr hProcess = Win32.OpenProcess(Win32.PROCESS_QUERY_LIMITED_INFORMATION, false, cmd.ProcessId);
        if (hProcess == IntPtr.Zero)
        {
            return new HelperResult
            {
                RequestId = cmd.RequestId,
                Success   = false,
                Error     = $"OpenProcess failed for pid={cmd.ProcessId}. Win32={Marshal.GetLastWin32Error()}."
            };
        }

        try
        {
            var buffer = new char[4096];
            uint size = (uint)buffer.Length;
            if (!Win32.QueryFullProcessImageNameW(hProcess, 0, buffer, ref size))
            {
                return new HelperResult
                {
                    RequestId = cmd.RequestId,
                    Success   = false,
                    Error     = $"QueryFullProcessImageNameW failed for pid={cmd.ProcessId}. " +
                                $"Win32={Marshal.GetLastWin32Error()}."
                };
            }

            return new HelperResult
            {
                RequestId = cmd.RequestId,
                Success   = true,
                ImagePath = new string(buffer, 0, (int)size)
            };
        }
        finally
        {
            Win32.CloseHandle(hProcess);
        }
    }
}
