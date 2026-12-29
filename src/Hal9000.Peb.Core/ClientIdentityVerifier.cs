using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Hal9000.Peb.Authenticode;
using Microsoft.Win32.SafeHandles;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 4 hardening (design §7.10): Authenticode + identity enforcement in the Client Registry.
/// A client cannot simply claim a <c>clientId</c> in its <c>Hello</c> — the process on the other
/// end of the pipe must actually match the registered image path and signing certificate, and
/// must be running in the same session as Core.
/// <para>
/// Two escape hatches remain for this single-workstation dev environment, both logged loudly:
/// <see cref="ClientRegistration.ExecutablePath"/> == <c>"*"</c> skips the path check, and
/// <see cref="ClientRegistration.SigningCertThumbprint"/> == <c>"DEV"</c> skips the Authenticode
/// check. Production registrations must set both to real values — per review #11, unsigned
/// binaries are unsupported outside development.
/// </para>
/// </summary>
internal static class ClientIdentityVerifier
{
    internal const string DevPathWildcard      = "*";
    internal const string DevThumbprintSentinel = "DEV";

    internal readonly record struct Result(
        bool    Ok,
        string? Detail,
        int?    Pid,
        string? ImagePath,
        string? Thumbprint,
        int?    SessionId = null,
        string? UserSid   = null);

    internal static async Task<Result> VerifyAsync(
        NamedPipeServerStream  pipe,
        ClientRegistration     client,
        IClientImageResolver   imageResolver,
        CancellationToken      cancellationToken,
        ISessionInfoProvider?  sessionInfoProvider = null)
    {
        // ── Resolve the connecting process. ────────────────────────────────────
        if (!NativeMethods.GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint pid))
            return new Result(false,
                $"Could not resolve the connecting process id (Win32={Marshal.GetLastWin32Error()}).",
                null, null, null);

        // Delegated to IClientImageResolver: see ImageResolvers.cs for why a plain in-process
        // OpenProcess call isn't enough once Core runs under its own virtual service account.
        string? imagePathOrNull = await imageResolver
            .ResolveImagePathAsync(pid, cancellationToken).ConfigureAwait(false);

        if (imagePathOrNull is null)
        {
            return new Result(false,
                $"Could not resolve the client process image for pid={pid}.",
                unchecked((int)pid), null, null);
        }
        string imagePath = imagePathOrNull;

        // ── Phase 6 correlation fields: resolved regardless of pass/fail below so that even a
        // denied connection's audit trail carries them (design: "trace the request across Core,
        // Helper, Approval UI, Client SDK" — a denial is part of that trail too). Best-effort;
        // null on any failure, never fatal to the auth decision itself.
        int? clientSessionIdForResult = NativeMethods
            .GetNamedPipeClientSessionId(pipe.SafePipeHandle, out uint rawClientSessionId)
                ? unchecked((int)rawClientSessionId)
                : null;
        string? userSid = TryResolveClientSid(pipe);

        // ── Interactive-session check. Console and RDP are both supported, but only the exact
        // named-pipe client's ACTIVE Windows session is accepted. Later stages bind this same id
        // and SID through UI and execution; they never select ambient console state.
        string? sessionDetail = await CheckSessionAsync(
            clientSessionIdForResult, userSid, sessionInfoProvider, cancellationToken).ConfigureAwait(false);
        if (sessionDetail is not null)
        {
            return new Result(false,
                sessionDetail,
                unchecked((int)pid), imagePath, null, clientSessionIdForResult, userSid);
        }

        if (!string.IsNullOrWhiteSpace(client.AllowedUserSid)
            && !string.Equals(client.AllowedUserSid, userSid, StringComparison.OrdinalIgnoreCase))
        {
            return new Result(false,
                $"Client user SID '{userSid ?? "(unknown)"}' does not match the registered SID.",
                unchecked((int)pid), imagePath, null, clientSessionIdForResult, userSid);
        }

        // ── Path check (dev bypass: ExecutablePath == "*"). ────────────────────
        if (!string.Equals(client.ExecutablePath, DevPathWildcard, StringComparison.Ordinal))
        {
            string normalizedActual   = NormalizePath(imagePath);
            string normalizedExpected = NormalizePath(client.ExecutablePath);
            if (!string.Equals(normalizedActual, normalizedExpected, StringComparison.OrdinalIgnoreCase))
            {
                return new Result(false,
                    $"Image path '{imagePath}' does not match the registered path " +
                    $"'{client.ExecutablePath}' for '{client.ClientId}'.",
                    unchecked((int)pid), imagePath, null, clientSessionIdForResult, userSid);
            }
        }

        // ── Authenticode check (dev bypass: SigningCertThumbprint == "DEV"). ───
        string? thumbprint = null;
        if (!string.Equals(client.SigningCertThumbprint, DevThumbprintSentinel, StringComparison.Ordinal))
        {
            try
            {
                AuthenticodeIdentity identity = AuthenticodeVerifier.Verify(
                    imagePath, client.SigningCertThumbprint, client.Publisher);
                thumbprint = identity.Thumbprint;
            }
            catch (Exception ex)
            {
                return new Result(false,
                    $"'{imagePath}' is not Authenticode-signed or trusted: {ex.Message}",
                    unchecked((int)pid), imagePath, null, clientSessionIdForResult, userSid);
            }
        }
        else
        {
            Console.Error.WriteLine(
                $"[auth] WARNING: client '{client.ClientId}' uses the DEV signing bypass — " +
                "unsupported outside development (review #11: unsigned binaries are unsupported).");
        }


        if (!Version.TryParse(client.MinVersion, out Version? minimumVersion))
            return new Result(false, $"Registered minimum version '{client.MinVersion}' is invalid.",
                unchecked((int)pid), imagePath, thumbprint, clientSessionIdForResult, userSid);

        string? fileVersionText = FileVersionInfo.GetVersionInfo(imagePath).FileVersion;
        if (!Version.TryParse(fileVersionText, out Version? fileVersion) || fileVersion < minimumVersion)
            return new Result(false,
                $"Client version '{fileVersionText ?? "(unknown)"}' is below required '{minimumVersion}'.",
                unchecked((int)pid), imagePath, thumbprint, clientSessionIdForResult, userSid);

        return new Result(true, null, unchecked((int)pid), imagePath, thumbprint, clientSessionIdForResult, userSid);
    }

    // Production uses the same authenticated Helper session inspector as approval/execution.
    // Core's virtual account cannot query another user's WTS session directly. Never fall back
    // to ambient console identity or a local query when the authenticated Helper query fails.
    internal static async Task<string?> CheckSessionAsync(int? sessionId, string? userSid,
        ISessionInfoProvider? provider, CancellationToken cancellationToken)
    {
        if (sessionId is not > 0) return "Client session could not be resolved as interactive.";
        if (provider is null)
            return NativeMethods.IsActiveInteractiveSession(sessionId.Value, out string detail) ? null : detail;
        if (string.IsNullOrWhiteSpace(userSid)) return "Client user SID could not be resolved.";

        try
        {
            InteractiveSessionInfo info = await provider.GetSessionInfoAsync(
                sessionId.Value, userSid, cancellationToken).ConfigureAwait(false);
            if (info.SessionId != sessionId || !info.IsLoggedIn || !info.IsActive
                || info.Availability == InteractiveSessionAvailability.Unknown)
                return info.UnavailableReason ?? "Authenticated client session is unavailable or mismatched.";
            return null;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return $"Authenticated client session query failed: {ex.Message}";
        }
    }

    /// <summary>
    /// Best-effort resolution of the connecting client's Windows identity as a SID string (Phase 6
    /// correlation field — "User SID when known"). <see cref="NamedPipeServerStream.GetImpersonationUserName"/>
    /// briefly impersonates the client to read its account name; translating that to a SID is a
    /// pure local lookup with no additional privilege requirement. Returns the account name itself
    /// (e.g. <c>"WORKSTATION\owner"</c>) if SID translation fails, so the field is still useful for a
    /// human reading the audit trail — <see langword="null"/> only when nothing could be resolved.
    /// </summary>
    private static string? TryResolveClientSid(NamedPipeServerStream pipe)
    {
        string? accountName;
        try
        {
            accountName = pipe.GetImpersonationUserName();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[auth] Could not resolve client identity for correlation: {ex.Message}");
            return null;
        }

        if (string.IsNullOrWhiteSpace(accountName)) return null;

        try
        {
            var sid = (SecurityIdentifier)new NTAccount(accountName).Translate(typeof(SecurityIdentifier));
            return sid.Value;
        }
        catch (Exception)
        {
            // SID translation can fail for accounts not resolvable on this machine (rare); the
            // account name itself is still a useful correlation value.
            return accountName;
        }
    }

    private static string NormalizePath(string path) => Path.GetFullPath(path).TrimEnd('\\');
}

/// <summary>P/Invoke surface for pipe-client identity resolution. Nothing else lives here.</summary>
internal static class NativeMethods
{
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint clientSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);

    /// <summary>Returns 0xFFFFFFFF when no session is attached to the physical console.</summary>
    [DllImport("kernel32.dll")]
    internal static extern uint WTSGetActiveConsoleSessionId();

    private enum WTS_INFO_CLASS { WTSUserName = 5, WTSConnectState = 8 }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer, uint sessionId, WTS_INFO_CLASS infoClass,
        out IntPtr buffer, out uint bytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    internal static bool IsActiveInteractiveSession(int sessionId, out string detail)
    {
        if (sessionId <= 0)
        {
            detail = $"Client session {sessionId} is not an interactive user session.";
            return false;
        }

        if (!WTSQuerySessionInformationW(IntPtr.Zero, unchecked((uint)sessionId),
                WTS_INFO_CLASS.WTSConnectState, out IntPtr stateBuffer, out _))
        {
            detail = $"Could not query client session {sessionId} state (Win32={Marshal.GetLastWin32Error()}).";
            return false;
        }
        try
        {
            if (Marshal.ReadInt32(stateBuffer) != 0) // WTSActive
            {
                detail = $"Client session {sessionId} is not active.";
                return false;
            }
        }
        finally { WTSFreeMemory(stateBuffer); }

        if (!WTSQuerySessionInformationW(IntPtr.Zero, unchecked((uint)sessionId),
                WTS_INFO_CLASS.WTSUserName, out IntPtr userBuffer, out _))
        {
            detail = $"Could not query client session {sessionId} user (Win32={Marshal.GetLastWin32Error()}).";
            return false;
        }
        try
        {
            string? user = Marshal.PtrToStringUni(userBuffer);
            if (string.IsNullOrWhiteSpace(user))
            {
                detail = $"Client session {sessionId} has no logged-on interactive user.";
                return false;
            }
        }
        finally { WTSFreeMemory(userBuffer); }

        detail = string.Empty;
        return true;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess, uint dwFlags, char[] lpExeName, ref uint lpdwSize);

    /// <summary>
    /// Resolves a process's image path using only PROCESS_QUERY_LIMITED_INFORMATION — the access
    /// level sufficient to identify a process when its DACL grants that access. This right is
    /// NOT automatically granted across accounts. Helper explicitly grants it to Core; client
    /// image queries are delegated to Helper. Core never receives SeDebugPrivilege.
    /// </summary>
    internal static bool TryGetImagePath(uint pid, out string? path)
    {
        path = null;
        IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hProcess == IntPtr.Zero) return false;

        try
        {
            var buffer = new char[4096];
            uint size = (uint)buffer.Length;
            if (!QueryFullProcessImageNameW(hProcess, 0, buffer, ref size)) return false;

            path = new string(buffer, 0, (int)size);
            return true;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

}
