using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Hal9000.Peb.Contracts.Control;
using Hal9000.Peb.Contracts.Session;
using Microsoft.Win32.SafeHandles;

namespace Hal9000.Peb.Helper;

// TEMPORARY Task 27 live-debugging instrumentation (2026-07-06, Commodore's session) — Console
// writes are useless here because Helper runs as a headless LocalSystem service with no console
// handle, so a real failure inside LaunchUiAsync was otherwise a total black hole. Remove once
// the current end-to-end investigation is closed out.
internal static class DebugLog
{
    private static readonly string Dir_ = System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HAL9000PEB");
    private static readonly string Path_ = System.IO.Path.Combine(Dir_, "helper-debug.log");
    private static readonly string FallbackPath_ = @"C:\Windows\Temp\peb-helper-debug-fallback.log";

    internal static void Write(string msg)
    {
        try
        {
            Directory.CreateDirectory(Dir_);
            File.AppendAllText(Path_, $"{DateTime.UtcNow:O} {msg}\r\n");
        }
        catch (Exception ex)
        {
            // If even THIS silently fails, at least try to leave a one-line breadcrumb saying so —
            // better than a total black hole for the second time in the same investigation.
            try { File.AppendAllText(FallbackPath_, $"{DateTime.UtcNow:O} DebugLog.Write to {Path_} FAILED: {ex.GetType().Name}: {ex.Message} -- original msg: {msg}\r\n"); }
            catch { /* truly best-effort */ }
        }
    }
}

/// <summary>
/// Handles <see cref="LaunchApprovalUiCommand"/>: projects the WPF approval dialog into the
/// active console session using WTSQueryUserToken + CreateProcessAsUserW (user integrity level —
/// NOT elevated; the UI only needs to render and read input, not hold privileges).
/// <para>
/// The opaque <see cref="LaunchApprovalUiCommand.DescriptorPayload"/> is written to a temp file
/// and handed to the UI subprocess unchanged and unparsed by the Helper. The subprocess writes
/// <c>APPROVED:{nonce}</c> or <c>DENIED:{nonce}</c> to stdout; the Helper reads that line and
/// returns it as <see cref="HelperResult.Decision"/>. Nonce verification is the Core's
/// responsibility.
/// </para>
/// <para>
/// Phase 4 hardening (T-7, design §6.2): when <see cref="LaunchApprovalUiCommand.SecureDesktop"/>
/// is set, <c>--secure-desktop</c> is passed on the command line. The Helper itself cannot create
/// that desktop — it runs in Session 0, and window-station names are resolved per-session, so
/// "WinSta0" from the Helper's own thread is Session 0's non-interactive station, not the
/// interactive user's. Instead the UI subprocess — already running inside the correct session
/// courtesy of <c>CreateProcessAsUserW</c> below — creates and switches to its own dedicated
/// desktop from within <c>App.xaml.cs</c>, where "WinSta0" correctly resolves to that session's
/// real interactive window station. This avoids any cross-session window-station trickery.
/// </para>
/// </summary>
internal static class ApprovalLauncher
{
    internal static async Task<HelperResult> LaunchAsync(
        LaunchApprovalUiCommand cmd,
        CancellationToken       ct)
    {
        // Write the opaque descriptor payload to a temp file — passed verbatim to the UI.
        //
        // Real, deterministic bug found live on HAL9000 during Task 27 end-to-end verification
        // (2026-07-06): this used to be Path.Combine(Path.GetTempPath(), ...). Path.GetTempPath()
        // for a LocalSystem process (the Helper) resolves to LocalSystem's own private temp
        // directory (C:\Windows\SystemTemp), which the interactive user — the identity the child
        // ApprovalUi.exe process actually runs as, via CreateProcessAsUserW below — has no read
        // access to at all. ApprovalUi's own OnStartup catches the resulting
        // UnauthorizedAccessException and calls Shutdown(2) *before ever creating a window*, so
        // this manifested as an instant, silent "UserDenied" with no dialog ever appearing — a
        // second, independent bug stacked on top of the isAsync FileStream one, both hiding behind
        // the exact same symptom. Fixed by writing the file with an explicit per-file ACL (below)
        // naming the actual target user's SID (extracted from the same token used to launch the
        // process) plus LocalSystem — correct regardless of which user is interactively logged on,
        // and independent of any shared directory's ACL state.
        string tempDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "HAL9000PEB", "approval-requests");
        string tempFile = Path.Combine(tempDir, $"peb-req-{cmd.RequestId:N}.json");

        IntPtr hUserToken = IntPtr.Zero;
        try
        {
            DebugLog.Write($"req={cmd.RequestId:D} LaunchAsync start");
            InteractiveSessionInfo availability = SessionInspector.Inspect(
                cmd.TargetSessionId, cmd.ExpectedUserSid);
            if (!availability.CanDisplayUi)
                throw new InvalidOperationException(
                    $"TARGET_SESSION_UNAVAILABLE: {availability.UnavailableReason}");

            hUserToken = TokenAcquisition.GetUserToken(cmd.TargetSessionId, cmd.ExpectedUserSid);
            DebugLog.Write($"req={cmd.RequestId:D} GetUserToken succeeded, hUserToken={hUserToken}");

            Directory.CreateDirectory(tempDir);
            await File.WriteAllTextAsync(tempFile, cmd.DescriptorPayload, Encoding.UTF8, ct)
                .ConfigureAwait(false);
            ProtectRequestFileForUser(tempFile, hUserToken);
            DebugLog.Write($"req={cmd.RequestId:D} wrote+ACL'd request file: {tempFile}");

            try
            {
                return await LaunchUiAsync(cmd, tempFile, hUserToken, ct).ConfigureAwait(false);
            }
            finally
            {
                try { File.Delete(tempFile); } catch { /* best-effort */ }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DebugLog.Write($"req={cmd.RequestId:D} EXCEPTION in LaunchAsync: {ex.GetType().FullName}: {ex.Message}\r\n{ex.StackTrace}");
            Console.Error.WriteLine($"[ApprovalLauncher] Error: {ex.Message}");
            return new HelperResult { RequestId = cmd.RequestId, Success = false, Error = ex.Message };
        }
        finally
        {
            if (hUserToken != IntPtr.Zero) Win32.CloseHandle(hUserToken);
        }
    }

    /// <summary>
    /// Locks the request file down to LocalSystem (this process) and the SPECIFIC target user
    /// (extracted from <paramref name="hUserToken"/>) only — fail-closed: if the SID can't be
    /// resolved or the ACL can't be applied, this throws rather than silently leaving the file
    /// with whatever default ACL the parent directory happened to have (which is exactly the
    /// class of bug this fix exists to avoid repeating).
    /// </summary>
    private static void ProtectRequestFileForUser(string path, IntPtr hUserToken)
    {
        SecurityIdentifier userSid = new WindowsIdentity(hUserToken).User
            ?? throw new InvalidOperationException("Could not resolve the target user's SID from the token.");

        var fileInfo = new FileInfo(path);
        FileSecurity security = fileInfo.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            userSid,
            FileSystemRights.ReadData | FileSystemRights.ReadAttributes |
            FileSystemRights.ReadExtendedAttributes | FileSystemRights.ReadPermissions |
            FileSystemRights.Synchronize,
            AccessControlType.Allow));

        fileInfo.SetAccessControl(security);
    }

    // ── Private implementation ───────────────────────────────────────────────

    private static async Task<HelperResult> LaunchUiAsync(
        LaunchApprovalUiCommand cmd,
        string                  tempFile,
        IntPtr                  hUserToken,
        CancellationToken       ct)
    {
        string exePath = LocateApprovalUiExe();
        string cmdLine = cmd.SecureDesktop
            ? BuildCommandLine(exePath,
                "--request-file", tempFile,
                "--nonce",        cmd.Nonce,
                "--secure-desktop")
            : BuildCommandLine(exePath,
                "--request-file", tempFile,
                "--nonce",        cmd.Nonce);

        // ── Create a pipe for stdout so we can read the decision line. ────────
        var sa = new Win32.SECURITY_ATTRIBUTES
        {
            nLength              = Marshal.SizeOf<Win32.SECURITY_ATTRIBUTES>(),
            lpSecurityDescriptor = IntPtr.Zero,
            bInheritHandle       = true
        };

        if (!Win32.CreatePipe(out IntPtr hReadRaw, out IntPtr hWriteRaw, ref sa, 0))
            throw new InvalidOperationException(
                $"CreatePipe failed. Win32={Marshal.GetLastWin32Error()}");

        // Make the read end non-inheritable — only the child needs the write end.
        Win32.SetHandleInformation(hReadRaw, Win32.HANDLE_FLAG_INHERIT, 0);

        IntPtr hProcess   = IntPtr.Zero;
        IntPtr hThread    = IntPtr.Zero;
        // hWriteRaw starts as a raw handle; we transfer it to the struct and close after launch.
        IntPtr hWrite     = hWriteRaw;
        // hReadRaw is taken by SafeFileHandle below; track separately so finally doesn't double-close.
        IntPtr hRead      = hReadRaw;
        IntPtr hNullInput = IntPtr.Zero;
        IntPtr hNullError = IntPtr.Zero;
        IntPtr attributeList = IntPtr.Zero;
        IntPtr inheritedHandleList = IntPtr.Zero;

        try
        {
            DebugLog.Write($"req={cmd.RequestId:D} LaunchUiAsync start, exePath={exePath}");

            hNullInput = Win32.CreateFileW(
                "NUL", Win32.GENERIC_READ,
                Win32.FILE_SHARE_READ | Win32.FILE_SHARE_WRITE,
                ref sa, Win32.OPEN_EXISTING, Win32.FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            if (hNullInput == Win32.INVALID_HANDLE_VALUE)
            {
                hNullInput = IntPtr.Zero;
                throw new InvalidOperationException(
                    $"CreateFileW(NUL stdin) failed. Win32={Marshal.GetLastWin32Error()}");
            }

            hNullError = Win32.CreateFileW(
                "NUL", Win32.GENERIC_WRITE,
                Win32.FILE_SHARE_READ | Win32.FILE_SHARE_WRITE,
                ref sa, Win32.OPEN_EXISTING, Win32.FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            if (hNullError == Win32.INVALID_HANDLE_VALUE)
            {
                hNullError = IntPtr.Zero;
                throw new InvalidOperationException(
                    $"CreateFileW(NUL stderr) failed. Win32={Marshal.GetLastWin32Error()}");
            }

            var startup = new Win32.STARTUPINFOEXW
            {
                StartupInfo = new Win32.STARTUPINFOW
                {
                    cb         = Marshal.SizeOf<Win32.STARTUPINFOEXW>(),
                    dwFlags    = Win32.STARTF_USESTDHANDLES,
                    hStdInput  = hNullInput,
                    hStdOutput = hWrite,
                    hStdError  = hNullError
                }
            };

            IntPtr attributeBytes = IntPtr.Zero;
            _ = Win32.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attributeBytes);
            if (attributeBytes == IntPtr.Zero)
                throw new InvalidOperationException("Could not size the approval inherited-handle allow-list.");
            attributeList = Marshal.AllocHGlobal(attributeBytes);
            if (!Win32.InitializeProcThreadAttributeList(attributeList, 1, 0, ref attributeBytes))
                throw new InvalidOperationException(
                    $"InitializeProcThreadAttributeList failed. Win32={Marshal.GetLastWin32Error()}");

            IntPtr[] inheritedHandles = [hNullInput, hWrite, hNullError];
            inheritedHandleList = Marshal.AllocHGlobal(IntPtr.Size * inheritedHandles.Length);
            Marshal.Copy(inheritedHandles, 0, inheritedHandleList, inheritedHandles.Length);
            if (!Win32.UpdateProcThreadAttribute(
                    attributeList, 0, Win32.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inheritedHandleList, new IntPtr(IntPtr.Size * inheritedHandles.Length),
                    IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException(
                    $"UpdateProcThreadAttribute(handle list) failed. Win32={Marshal.GetLastWin32Error()}");
            startup.AttributeList = attributeList;

            InteractiveSessionInfo immediateAvailability = SessionInspector.Inspect(
                cmd.TargetSessionId, cmd.ExpectedUserSid);
            if (!immediateAvailability.CanDisplayUi)
                throw new InvalidOperationException(
                    $"TARGET_SESSION_UNAVAILABLE_AT_APPROVAL: {immediateAvailability.UnavailableReason}");

            if (!Win32.CreateProcessAsUserExtendedW(
                    hUserToken,
                    null,
                    cmdLine,
                    IntPtr.Zero, IntPtr.Zero,
                    bInheritHandles: true,
                    Win32.CREATE_NO_WINDOW | Win32.EXTENDED_STARTUPINFO_PRESENT,
                    IntPtr.Zero,
                    null,
                    ref startup,
                    out Win32.PROCESS_INFORMATION pi))
            {
                int err = Marshal.GetLastWin32Error();
                DebugLog.Write($"req={cmd.RequestId:D} CreateProcessAsUserW FAILED, Win32={err}, cmdLine={cmdLine}");
                throw new InvalidOperationException(
                    $"CreateProcessAsUserW failed for ApprovalUi. " +
                    $"Win32={err}");
            }

            DebugLog.Write($"req={cmd.RequestId:D} CreateProcessAsUserW succeeded, pid={pi.dwProcessId}, cmdLine={cmdLine}");
            hProcess = pi.hProcess;
            hThread  = pi.hThread;

            // Close the write end in this process — the child has it via handle inheritance.
            Win32.CloseHandle(hWrite);
            hWrite = IntPtr.Zero;

            // Wrap the read end in a managed FileStream so we can use async StreamReader.
            // SafeFileHandle takes ownership of hRead; null it out to prevent double-close.
            //
            // Real, 100%-reproducible bug found live on HAL9000 during Task 27 end-to-end
            // verification (2026-07-06): this was originally constructed with isAsync: true.
            // Win32 CreatePipe() (used above to build hReadRaw/hWriteRaw) creates anonymous pipes
            // that can NEVER be opened for overlapped I/O — there is no flag to request it; that's
            // a hard Win32 API limitation, not a configuration choice. .NET's FileStream
            // constructor validates this and throws ArgumentException("Handle does not support
            // asynchronous operations...") unconditionally whenever isAsync: true is paired with
            // a handle that wasn't opened with FILE_FLAG_OVERLAPPED. This means the approval flow
            // was DETERMINISTICALLY broken on every single real invocation: CreateProcessAsUserW
            // would genuinely succeed (the dialog process really did launch into the interactive
            // session), but the Helper crashed immediately afterward trying to read the decision,
            // before ever reading a line — surfacing to Core, and then the client, as an
            // instant "UserDenied" with no dialog ever visibly acted on. No amount of unit testing
            // could catch this: it only manifests with a genuine Win32 anonymous pipe handle, which
            // every fake/mock in the test suite necessarily replaces. Fixed by using isAsync: false
            // — StreamReader.ReadLineAsync still works correctly over a synchronous FileStream (the
            // async illusion is provided by StreamReader itself via a thread-pool thread), which is
            // entirely acceptable here: this is a background Helper operation waiting on a single
            // short line from a child process, not a hot path.
            string? decision;
            await using (var fs = new FileStream(
                new SafeFileHandle(hRead, ownsHandle: true),
                FileAccess.Read, bufferSize: 256, isAsync: false))
            {
                hRead = IntPtr.Zero;
                using var reader = new StreamReader(fs, Encoding.UTF8);
                decision = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            }

            DebugLog.Write($"req={cmd.RequestId:D} stdout line read: decision='{decision ?? "(null)"}'");

            // Brief grace period for WPF shutdown sequence.
            Win32.WaitForSingleObject(hProcess, 5_000);

            uint exitCode = 0xFFFFFFFF;
            Win32.GetExitCodeProcess(hProcess, out exitCode);
            DebugLog.Write($"req={cmd.RequestId:D} ApprovalUi process exit code: {exitCode} (0x{exitCode:X8})");

            Console.WriteLine(
                $"[ApprovalLauncher] req={cmd.RequestId:D} approvalId={cmd.ApprovalId:D}  " +
                $"decision='{decision ?? "(null)"}'");

            return new HelperResult
            {
                RequestId = cmd.RequestId,
                Success   = (exitCode == 0 && decision == $"APPROVED:{cmd.Nonce}")
                            || (exitCode is 0 or 1 && decision == $"DENIED:{cmd.Nonce}"), // WPF close/X exits 0.
                Error     = decision is null ? $"ApprovalUi exited without a decision. ExitCode={exitCode}." : null,
                Decision  = decision,
                SessionId = cmd.TargetSessionId,
                UserSid   = cmd.ExpectedUserSid
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            DebugLog.Write($"req={cmd.RequestId:D} EXCEPTION: {ex.GetType().FullName}: {ex.Message}\r\n{ex.StackTrace}");
            Console.Error.WriteLine($"[ApprovalLauncher] Error: {ex.Message}");
            return new HelperResult
            {
                RequestId = cmd.RequestId,
                Success   = false,
                Error     = ex.Message
            };
        }
        finally
        {
            // hUserToken is owned by the caller (LaunchAsync) now — closed there, not here.
            if (hWrite   != IntPtr.Zero) Win32.CloseHandle(hWrite);
            if (hRead    != IntPtr.Zero) Win32.CloseHandle(hRead);
            if (hNullInput != IntPtr.Zero) Win32.CloseHandle(hNullInput);
            if (hNullError != IntPtr.Zero) Win32.CloseHandle(hNullError);
            if (attributeList != IntPtr.Zero)
            {
                Win32.DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
            }
            if (inheritedHandleList != IntPtr.Zero) Marshal.FreeHGlobal(inheritedHandleList);
            if (hThread  != IntPtr.Zero) Win32.CloseHandle(hThread);
            if (hProcess != IntPtr.Zero) Win32.CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Locate <c>Hal9000.Peb.ApprovalUi.exe</c> relative to the Helper's own binary.
    /// Checks adjacent first (publish / post-build-copy layout), then the dev-build tree.
    /// </summary>
    private static string LocateApprovalUiExe()
    {
        const string exeName = "Hal9000.Peb.ApprovalUi.exe";

        // 1. Adjacent to Helper exe (publish or post-build copy).
        string adjacent = Path.Combine(AppContext.BaseDirectory, exeName);
        if (File.Exists(adjacent)) return adjacent;

        // 2. Dev-build: Helper lives at …/src/Hal9000.Peb.Helper/bin/{cfg}/{tfm}/
        //    Walk up 4 levels to reach …/src/, then enter the sibling project.
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 4 && dir?.Parent is not null; i++) dir = dir.Parent;

        if (dir is not null)
        {
            foreach (string cfg in new[] { "Release", "Debug" })
            {
                string candidate = Path.Combine(
                    dir.FullName,
                    "Hal9000.Peb.ApprovalUi", "bin", cfg, "net10.0-windows",
                    exeName);
                if (File.Exists(candidate)) return candidate;
            }
        }

        throw new FileNotFoundException(
            $"'{exeName}' not found adjacent to Helper or in the dev-build tree. " +
            $"Run 'dotnet build HAL9000.PEB.sln' first.",
            adjacent);
    }

    /// <summary>
    /// Build a Windows command-line string, quoting arguments that contain spaces or quotes.
    /// </summary>
    private static string BuildCommandLine(string exe, params string[] args)
    {
        var sb = new StringBuilder();
        AppendArg(sb, exe);
        foreach (string a in args)
        {
            sb.Append(' ');
            AppendArg(sb, a);
        }
        return sb.ToString();
    }

    private static void AppendArg(StringBuilder sb, string arg)
    {
        bool needsQuote = arg.Contains(' ') || arg.Contains('"');
        if (needsQuote) sb.Append('"');
        sb.Append(needsQuote ? arg.Replace("\"", "\\\"") : arg);
        if (needsQuote) sb.Append('"');
    }
}
