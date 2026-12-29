using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;
using Hal9000.Peb.Contracts.Session;
using Microsoft.Win32.SafeHandles;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Handles <see cref="LaunchProcessCommand"/>: acquires the correct token
/// (user-IL or linked-elevated), launches the approved process via CreateProcessAsUserW,
/// streams stdout/stderr as <see cref="HelperOutputChunk"/> messages to the Core, and returns
/// a terminal <see cref="HelperResult"/> once the process exits or times out.
/// </summary>
internal static class ProcessLauncher
{
    private const int ReadBufferSize = 4 * 1024;   // 4 KB per pump iteration

    internal static async Task<HelperResult> LaunchAsync(
        LaunchProcessCommand cmd,
        Stream               controlPipe,
        CancellationToken    ct)
    {
        var started = DateTimeOffset.UtcNow;
        try
        {
            return await LaunchCoreAsync(cmd, controlPipe, started, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[ProcessLauncher] Error: {ex.Message}");
            return new HelperResult
            {
                RequestId = cmd.RequestId,
                Success   = false,
                Error     = ex.Message
            };
        }
    }

    // ── Private implementation ───────────────────────────────────────────────

    private static async Task<HelperResult> LaunchCoreAsync(
        LaunchProcessCommand cmd,
        Stream               controlPipe,
        DateTimeOffset       started,
        CancellationToken    ct)
    {
        IntPtr hUserToken   = IntPtr.Zero;
        IntPtr hProcToken   = IntPtr.Zero;
        IntPtr hProcess     = IntPtr.Zero;
        IntPtr hThread      = IntPtr.Zero;
        IntPtr hStdoutRead  = IntPtr.Zero;
        IntPtr hStdoutWrite = IntPtr.Zero;
        IntPtr hStderrRead  = IntPtr.Zero;
        IntPtr hStderrWrite = IntPtr.Zero;
        IntPtr hStdinRead   = IntPtr.Zero;
        IntPtr hStdinWrite  = IntPtr.Zero;
        IntPtr attributeList = IntPtr.Zero;
        IntPtr inheritedHandleList = IntPtr.Zero;
        IntPtr hProfile     = IntPtr.Zero;
        IntPtr hEnvBlock    = IntPtr.Zero;
        bool   profileLoaded = false;

        try
        {
            // ── Token acquisition ─────────────────────────────────────────────
            InteractiveSessionInfo availability = SessionInspector.Inspect(
                cmd.TargetSessionId, cmd.ExpectedUserSid);
            if (!availability.CanDisplayUi)
                throw new InvalidOperationException(
                    $"TARGET_SESSION_UNAVAILABLE_BEFORE_EXECUTION: {availability.UnavailableReason}");

            hUserToken = TokenAcquisition.GetUserToken(cmd.TargetSessionId, cmd.ExpectedUserSid);
            hProcToken = cmd.TokenMode == TokenMode.UserElevated
                ? TokenAcquisition.GetLinkedElevatedToken(hUserToken)
                : TokenAcquisition.DuplicateAsPrimary(hUserToken);

            // ── Make objects this process creates owned by/accessible to the actual user ──
            // A split-token elevated process's default owner is the Administrators group, not
            // the user — so any file it creates without an explicit security descriptor (the
            // common case: Export-Clixml, redirected output, etc.) ends up owned by
            // Administrators, and the SAME interactive user's own non-elevated session can't
            // read it back without a manual ACL fix. Found live 2026-07-29 (the exported
            // credential file needed a manual icacls grant). Fixing the token's default
            // owner/DACL here — rather than ACLing individual known files the way
            // ApprovalLauncher.ProtectRequestFileForUser does — covers every file an arbitrary
            // approved command creates, since we can't know its file list in advance.
            ApplyUserAccessibleTokenDefaults(hProcToken);

            // ── Load the user's profile + build a real per-user environment block ─────
            // Without this, CreateProcessAsUserW's spawned process inherits the CALLING
            // process's environment (the Helper's — LocalSystem), so USERPROFILE/APPDATA/etc.
            // all resolve to C:\Windows\System32\config\systemprofile regardless of whose
            // token was used. Found live 2026-07-29: Export-Clixml (DPAPI CurrentUser scope)
            // silently wrote an unrecoverable blob because the user's hive was never loaded.
            string accountName = new WindowsIdentity(hProcToken).Name;
            string bareUserName = accountName.Contains('\\')
                ? accountName[(accountName.IndexOf('\\') + 1)..]
                : accountName;

            var profileInfo = new Win32.PROFILEINFO
            {
                dwSize     = Marshal.SizeOf<Win32.PROFILEINFO>(),
                dwFlags    = Win32.PI_NOUI,
                lpUserName = bareUserName
            };

            if (!Win32.LoadUserProfileW(hProcToken, ref profileInfo))
                throw new InvalidOperationException(
                    $"LoadUserProfileW failed for '{accountName}'. Win32={Marshal.GetLastWin32Error()}");

            profileLoaded = true;
            hProfile = profileInfo.hProfile;

            if (!Win32.CreateEnvironmentBlock(out hEnvBlock, hProcToken, false))
                throw new InvalidOperationException(
                    $"CreateEnvironmentBlock failed for '{accountName}'. Win32={Marshal.GetLastWin32Error()}");

            // ── Create stdout/stderr pipes ────────────────────────────────────
            var sa = new Win32.SECURITY_ATTRIBUTES
            {
                nLength              = Marshal.SizeOf<Win32.SECURITY_ATTRIBUTES>(),
                lpSecurityDescriptor = IntPtr.Zero,
                bInheritHandle       = true
            };

            if (!Win32.CreatePipe(out hStdoutRead, out hStdoutWrite, ref sa, 0))
                throw new InvalidOperationException(
                    $"CreatePipe(stdout) failed. Win32={Marshal.GetLastWin32Error()}");

            if (!Win32.CreatePipe(out hStderrRead, out hStderrWrite, ref sa, 0))
                throw new InvalidOperationException(
                    $"CreatePipe(stderr) failed. Win32={Marshal.GetLastWin32Error()}");

            if (!Win32.CreatePipe(out hStdinRead, out hStdinWrite, ref sa, 0))
                throw new InvalidOperationException(
                    $"CreatePipe(stdin) failed. Win32={Marshal.GetLastWin32Error()}");

            // Read ends must NOT be inherited — the child only gets the write ends.
            Win32.SetHandleInformation(hStdoutRead, Win32.HANDLE_FLAG_INHERIT, 0);
            Win32.SetHandleInformation(hStderrRead, Win32.HANDLE_FLAG_INHERIT, 0);
            Win32.SetHandleInformation(hStdinWrite, Win32.HANDLE_FLAG_INHERIT, 0);
            Win32.CloseHandle(hStdinWrite); hStdinWrite = IntPtr.Zero; // child receives EOF

            // ── Launch ────────────────────────────────────────────────────────
            string cmdLine = BuildCommandLine(cmd.Executable, cmd.Arguments);

            var startup = new Win32.STARTUPINFOEXW
            {
                StartupInfo = new Win32.STARTUPINFOW
                {
                    cb         = Marshal.SizeOf<Win32.STARTUPINFOEXW>(),
                    dwFlags    = Win32.STARTF_USESTDHANDLES,
                    hStdInput  = hStdinRead,
                    hStdOutput = hStdoutWrite,
                    hStdError  = hStderrWrite
                }
            };

            IntPtr attributeBytes = IntPtr.Zero;
            _ = Win32.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attributeBytes);
            if (attributeBytes == IntPtr.Zero)
                throw new InvalidOperationException("Could not size the inherited-handle allow-list.");
            attributeList = Marshal.AllocHGlobal(attributeBytes);
            if (!Win32.InitializeProcThreadAttributeList(attributeList, 1, 0, ref attributeBytes))
                throw new InvalidOperationException(
                    $"InitializeProcThreadAttributeList failed. Win32={Marshal.GetLastWin32Error()}");

            IntPtr[] inheritedHandles = [hStdinRead, hStdoutWrite, hStderrWrite];
            inheritedHandleList = Marshal.AllocHGlobal(IntPtr.Size * inheritedHandles.Length);
            Marshal.Copy(inheritedHandles, 0, inheritedHandleList, inheritedHandles.Length);
            if (!Win32.UpdateProcThreadAttribute(
                    attributeList, 0, Win32.PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inheritedHandleList, new IntPtr(IntPtr.Size * inheritedHandles.Length),
                    IntPtr.Zero, IntPtr.Zero))
                throw new InvalidOperationException(
                    $"UpdateProcThreadAttribute(handle list) failed. Win32={Marshal.GetLastWin32Error()}");
            startup.AttributeList = attributeList;

            string? workDir = string.IsNullOrEmpty(cmd.WorkingDirectory) ? null : cmd.WorkingDirectory;

            // Re-evaluate immediately before the privileged process creation. The session can
            // lock, disconnect, or change user while token/profile/pipe setup is in progress.
            InteractiveSessionInfo immediateAvailability = SessionInspector.Inspect(
                cmd.TargetSessionId, cmd.ExpectedUserSid);
            if (!immediateAvailability.CanDisplayUi)
                throw new InvalidOperationException(
                    $"TARGET_SESSION_UNAVAILABLE_AT_EXECUTION: {immediateAvailability.UnavailableReason}");

            if (!Win32.CreateProcessAsUserExtendedW(
                    hProcToken,
                    null,
                    cmdLine,
                    IntPtr.Zero, IntPtr.Zero,
                    bInheritHandles: true,
                    Win32.CREATE_NO_WINDOW | Win32.CREATE_UNICODE_ENVIRONMENT | Win32.EXTENDED_STARTUPINFO_PRESENT,
                    hEnvBlock,
                    workDir,
                    ref startup,
                    out Win32.PROCESS_INFORMATION pi))
            {
                throw new InvalidOperationException(
                    $"CreateProcessAsUserW failed. " +
                    $"Win32={Marshal.GetLastWin32Error()}  exe='{cmd.Executable}'");
            }

            hProcess = pi.hProcess;
            hThread  = pi.hThread;

            // Close write ends in this process — the child owns them via inheritance.
            Win32.CloseHandle(hStdoutWrite); hStdoutWrite = IntPtr.Zero;
            Win32.CloseHandle(hStderrWrite); hStderrWrite = IntPtr.Zero;
            Win32.CloseHandle(hStdinRead); hStdinRead = IntPtr.Zero;

            Console.WriteLine(
                $"[ProcessLauncher] Launched pid={pi.dwProcessId}  req={cmd.RequestId:D} " +
                $"approvalId={cmd.ApprovalId:D}  token={cmd.TokenMode}  exe='{cmd.Executable}'");

            // ── Pump stdout and stderr in parallel ────────────────────────────
            // writeLock serialises ControlChannel.WriteAsync calls from both pump tasks.
            var writeLock  = new SemaphoreSlim(1, 1);
            var pumpState  = new PumpState(cmd.MaxOutputBytes);

            // Transfer read-end ownership to PumpAsync via SafeFileHandle.
            IntPtr hSoRead = hStdoutRead; hStdoutRead = IntPtr.Zero;
            IntPtr hSeRead = hStderrRead; hStderrRead = IntPtr.Zero;

            Task stdoutTask = PumpAsync(
                hSoRead, OutputStream.Stdout,
                cmd.RequestId, controlPipe, writeLock, pumpState, ct);

            Task stderrTask = PumpAsync(
                hSeRead, OutputStream.Stderr,
                cmd.RequestId, controlPipe, writeLock, pumpState, ct);

            // ── Wait for process exit (or timeout) ────────────────────────────
            uint timeoutMs = cmd.TimeoutSeconds <= 0
                ? Win32.INFINITE
                : (uint)Math.Min((long)cmd.TimeoutSeconds * 1000, uint.MaxValue - 1);

            uint waitResult = Win32.WaitForSingleObject(hProcess, timeoutMs);
            bool timedOut   = waitResult == Win32.WAIT_TIMEOUT;

            if (timedOut)
            {
                Console.WriteLine(
                    $"[ProcessLauncher] Timeout ({cmd.TimeoutSeconds}s)  req={cmd.RequestId:D} — terminating.");
                Win32.TerminateProcess(hProcess, unchecked((uint)-1));
            }

            // Drain pump tasks (process has exited so pipe write-ends are closed; reads drain quickly).
            await Task.WhenAll(stdoutTask, stderrTask).ConfigureAwait(false);

            Win32.GetExitCodeProcess(hProcess, out uint rawExit);
            TimeSpan duration = DateTimeOffset.UtcNow - started;

            Console.WriteLine(
                $"[ProcessLauncher] Completed  exit={rawExit}  " +
                $"duration={duration.TotalMilliseconds:F0}ms  req={cmd.RequestId:D}");

            return new HelperResult
            {
                RequestId       = cmd.RequestId,
                Success         = !timedOut,
                ProcessId       = pi.dwProcessId,
                ExitCode        = (int)rawExit,
                DurationMs      = (long)duration.TotalMilliseconds,
                OutputTruncated = pumpState.Truncated,
                SessionId       = cmd.TargetSessionId,
                UserSid         = cmd.ExpectedUserSid
            };
        }
        finally
        {
            if (hStdoutWrite != IntPtr.Zero) Win32.CloseHandle(hStdoutWrite);
            if (hStderrWrite != IntPtr.Zero) Win32.CloseHandle(hStderrWrite);
            if (hStdoutRead  != IntPtr.Zero) Win32.CloseHandle(hStdoutRead);
            if (hStderrRead  != IntPtr.Zero) Win32.CloseHandle(hStderrRead);
            if (hStdinRead   != IntPtr.Zero) Win32.CloseHandle(hStdinRead);
            if (hStdinWrite  != IntPtr.Zero) Win32.CloseHandle(hStdinWrite);
            if (attributeList != IntPtr.Zero)
            {
                Win32.DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
            }
            if (inheritedHandleList != IntPtr.Zero) Marshal.FreeHGlobal(inheritedHandleList);
            if (hThread      != IntPtr.Zero) Win32.CloseHandle(hThread);
            if (hProcess     != IntPtr.Zero) Win32.CloseHandle(hProcess);
            if (hEnvBlock    != IntPtr.Zero) Win32.DestroyEnvironmentBlock(hEnvBlock);
            // Must unload before closing hProcToken — UnloadUserProfile needs the same token
            // LoadUserProfileW was called with.
            if (profileLoaded) Win32.UnloadUserProfile(hProcToken, hProfile);
            if (hProcToken   != IntPtr.Zero) Win32.CloseHandle(hProcToken);
            if (hUserToken   != IntPtr.Zero) Win32.CloseHandle(hUserToken);
        }
    }

    // ── Token default owner/DACL ─────────────────────────────────────────────

    /// <summary>
    /// Sets <paramref name="hProcToken"/>'s TokenOwner to the token's own user SID and its
    /// TokenDefaultDacl to grant that user (plus Administrators/SYSTEM) full control — so
    /// objects the launched process creates without an explicit security descriptor are usable
    /// by the actual interactive user afterward, not locked to Administrators.
    /// </summary>
    private static void ApplyUserAccessibleTokenDefaults(IntPtr hProcToken)
    {
        using var identity = new WindowsIdentity(hProcToken);
        SecurityIdentifier userSid = identity.User
            ?? throw new InvalidOperationException("Could not resolve the user SID from the process token.");

        byte[] sidBytes = new byte[userSid.BinaryLength];
        userSid.GetBinaryForm(sidBytes, 0);
        IntPtr sidPtr = Marshal.AllocHGlobal(sidBytes.Length);
        try
        {
            Marshal.Copy(sidBytes, 0, sidPtr, sidBytes.Length);
            SetOwner(hProcToken, sidPtr);
            SetDefaultDacl(hProcToken, userSid);
        }
        finally
        {
            Marshal.FreeHGlobal(sidPtr);
        }
    }

    private static void SetOwner(IntPtr hProcToken, IntPtr sidPtr)
    {
        var tokenOwner = new Win32.TOKEN_OWNER { Owner = sidPtr };
        IntPtr buf = Marshal.AllocHGlobal(Marshal.SizeOf<Win32.TOKEN_OWNER>());
        try
        {
            Marshal.StructureToPtr(tokenOwner, buf, false);
            if (!Win32.SetTokenInformation(
                    hProcToken, Win32.TOKEN_INFORMATION_CLASS.TokenOwner,
                    buf, Marshal.SizeOf<Win32.TOKEN_OWNER>()))
                throw new InvalidOperationException(
                    $"SetTokenInformation(TokenOwner) failed. Win32={Marshal.GetLastWin32Error()}");
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static void SetDefaultDacl(IntPtr hProcToken, SecurityIdentifier userSid)
    {
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        const int fullControl = unchecked((int)FileSystemRights.FullControl);

        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 3);
        dacl.AddAccess(AccessControlType.Allow, userSid, fullControl, InheritanceFlags.None, PropagationFlags.None);
        dacl.AddAccess(AccessControlType.Allow, admins,  fullControl, InheritanceFlags.None, PropagationFlags.None);
        dacl.AddAccess(AccessControlType.Allow, system,  fullControl, InheritanceFlags.None, PropagationFlags.None);

        byte[] daclBytes = new byte[dacl.BinaryLength];
        dacl.GetBinaryForm(daclBytes, 0);
        IntPtr daclPtr = Marshal.AllocHGlobal(daclBytes.Length);
        try
        {
            Marshal.Copy(daclBytes, 0, daclPtr, daclBytes.Length);
            var tokenDacl = new Win32.TOKEN_DEFAULT_DACL { DefaultDacl = daclPtr };
            IntPtr buf = Marshal.AllocHGlobal(Marshal.SizeOf<Win32.TOKEN_DEFAULT_DACL>());
            try
            {
                Marshal.StructureToPtr(tokenDacl, buf, false);
                if (!Win32.SetTokenInformation(
                        hProcToken, Win32.TOKEN_INFORMATION_CLASS.TokenDefaultDacl,
                        buf, Marshal.SizeOf<Win32.TOKEN_DEFAULT_DACL>()))
                    throw new InvalidOperationException(
                        $"SetTokenInformation(TokenDefaultDacl) failed. Win32={Marshal.GetLastWin32Error()}");
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(daclPtr);
        }
    }

    // ── Output pump ──────────────────────────────────────────────────────────

    /// <summary>Shared mutable state between the stdout and stderr pump tasks.</summary>
    private sealed class PumpState
    {
        internal readonly long MaxBytes;
        internal long TotalBytes;   // Interlocked
        private  int  _truncated;   // Interlocked flag (0/1)

        internal PumpState(long maxBytes) { MaxBytes = maxBytes; }

        internal bool Truncated => Interlocked.CompareExchange(ref _truncated, 0, 0) == 1;

        internal void SetTruncated() => Interlocked.Exchange(ref _truncated, 1);
    }

    private static async Task PumpAsync(
        IntPtr            hReadPipe,
        OutputStream      stream,
        Guid              requestId,
        Stream            controlPipe,
        SemaphoreSlim     writeLock,
        PumpState         state,
        CancellationToken ct)
    {
        // Same real, deterministic bug as ApprovalLauncher.LaunchUiAsync (found live on HAL9000,
        // Task 27, 2026-07-06): hReadPipe comes from Win32 CreatePipe(), whose anonymous pipes can
        // never be opened for overlapped I/O — isAsync: true unconditionally throws
        // ArgumentException here. This is the actual command-output-streaming path (used by every
        // real PowerShell/Cmd/Native execution after approval), so this one bug alone would have
        // broken 100% of real executions, not just the approval dialog step. Fixed to isAsync:
        // false; ReadAsync below still behaves correctly (via a thread-pool thread) over a
        // synchronous-handle FileStream.
        await using var fs = new FileStream(
            new SafeFileHandle(hReadPipe, ownsHandle: true),
            FileAccess.Read, ReadBufferSize, isAsync: false);

        byte[] buf       = new byte[ReadBufferSize];
        long   localSeq  = 0;

        while (true)
        {
            int n;
            try
            {
                n = await fs.ReadAsync(buf.AsMemory(0, ReadBufferSize), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ProcessLauncher] Pump({stream}) read error: {ex.Message}");
                break;
            }

            if (n == 0) break;   // EOF — process closed the write end

            long newTotal = Interlocked.Add(ref state.TotalBytes, n);
            if (newTotal > state.MaxBytes)
            {
                state.SetTruncated();
                // Drain without forwarding so the child's writes don't block the pipe buffer.
                try
                {
                    while (await fs.ReadAsync(buf.AsMemory(), ct).ConfigureAwait(false) > 0) { }
                }
                catch { /* ignore drain errors */ }
                break;
            }

            string b64   = Convert.ToBase64String(buf, 0, n);
            long   seq   = localSeq++;
            var    chunk = new HelperOutputChunk
            {
                RequestId  = requestId,
                Stream     = stream,
                DataBase64 = b64,
                Seq        = seq
            };

            try
            {
                await writeLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    await ControlChannel.WriteAsync(controlPipe, chunk, ct).ConfigureAwait(false);
                }
                finally
                {
                    writeLock.Release();
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ProcessLauncher] Pump({stream}) write error: {ex.Message}");
                break;
            }
        }
    }

    // ── Command-line builder ─────────────────────────────────────────────────

    private static string BuildCommandLine(string exe, IReadOnlyList<string> args)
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
