using System.Runtime.InteropServices;
using System.Security.Principal;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Phase 6 (design §6.2 extension): gathers <see cref="SessionRawFacts"/> about the interactive
/// session using WTS APIs, then hands them to the shared, platform-independent
/// <see cref="SessionAvailabilityEvaluator"/> for the actual "can we show UI" decision. This class
/// does the OS query only — it makes no policy judgment itself (review #12: the Helper contains no
/// business logic), which is exactly why the decision logic lives in Contracts instead of here.
/// Request processing always inspects the exact authenticated pipe-client session and verifies
/// its user SID. Physical-console and active RDP sessions use the same path. Ambient console
/// lookup remains diagnostics-only and can never authorize UI or execution.
/// </summary>
internal static class SessionInspector
{
    /// <summary>Gather facts about exactly the authenticated client session.</summary>
    internal static InteractiveSessionInfo Inspect(int targetSessionId, string expectedUserSid)
    {
        SessionRawFacts facts = GatherSessionFacts(unchecked((uint)targetSessionId), expectedUserSid);
        return SessionAvailabilityEvaluator.Evaluate(facts);
    }

    /// <summary>Operator diagnostics only. Request authorization never uses this ambient lookup.</summary>
    internal static InteractiveSessionInfo InspectDiagnostic()
    {
        uint sessionId = Win32.WTSGetActiveConsoleSessionId();
        if (sessionId == 0xFFFFFFFF)
            return InteractiveSessionInfo.Unavailable("No session is attached to the physical console.");
        return SessionAvailabilityEvaluator.Evaluate(GatherSessionFacts(sessionId, expectedUserSid: null));
    }

    // ── Fact gathering ────────────────────────────────────────────────────────

    private static SessionRawFacts GatherSessionFacts(uint sessionId, string? expectedUserSid)
    {
        if (sessionId == 0xFFFFFFFF || sessionId == 0)
        {
            return new SessionRawFacts { SessionExists = false };
        }

        try
        {
            string? userName       = QueryString(sessionId, Win32.WTS_INFO_CLASS.WTSUserName);
            string? domainName     = QueryString(sessionId, Win32.WTS_INFO_CLASS.WTSDomainName);
            string? winStationName = QueryString(sessionId, Win32.WTS_INFO_CLASS.WTSWinStationName);

            SessionConnectState connectState = QueryConnectState(sessionId);
            bool isRemoteProtocol            = QueryIsRemoteProtocol(sessionId, winStationName);
            bool? isLocked                   = QueryIsLocked(sessionId);
            bool shellRunning                = IsShellRunning(unchecked((int)sessionId));

            if (!string.IsNullOrWhiteSpace(expectedUserSid))
            {
                if (string.IsNullOrWhiteSpace(userName))
                    throw new InvalidOperationException("The target session has no logged-on user.");

                string account = string.IsNullOrWhiteSpace(domainName)
                    ? userName
                    : $"{domainName}\\{userName}";
                string actualSid = ((SecurityIdentifier)new NTAccount(account)
                    .Translate(typeof(SecurityIdentifier))).Value;
                if (!string.Equals(actualSid, expectedUserSid, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException(
                        $"Target session user SID mismatch (expected {expectedUserSid}, observed {actualSid}).");
            }

            return new SessionRawFacts
            {
                SessionId        = unchecked((int)sessionId),
                SessionExists    = true,
                UserName         = string.IsNullOrEmpty(userName) ? null : userName,
                DomainName       = string.IsNullOrEmpty(domainName) ? null : domainName,
                WinStationName   = winStationName,
                ConnectState     = connectState,
                IsRemoteProtocol = isRemoteProtocol,
                IsLocked         = isLocked,
                ShellRunning     = shellRunning
            };
        }
        catch (Exception ex)
        {
            return new SessionRawFacts
            {
                SessionId       = unchecked((int)sessionId),
                SessionExists   = true,
                DetectionError  = ex.Message
            };
        }
    }

    /// <summary>Diagnostics-only: every session currently known to the machine, for the
    /// <c>hal9000-peb status</c> report. Never used by the availability decision itself.</summary>
    internal static IReadOnlyList<(int SessionId, string? WinStationName, string State)> EnumerateAllSessions()
    {
        var results = new List<(int, string?, string)>();

        if (!Win32.WTSEnumerateSessionsW(Win32.WTS_CURRENT_SERVER_HANDLE, 0, 1, out IntPtr pSessions, out int count))
            return results;

        try
        {
            int entrySize = Marshal.SizeOf<Win32.WTS_SESSION_INFO>();
            for (int i = 0; i < count; i++)
            {
                IntPtr entryPtr = IntPtr.Add(pSessions, i * entrySize);
                var entry = Marshal.PtrToStructure<Win32.WTS_SESSION_INFO>(entryPtr);
                string? name = entry.pWinStationName == IntPtr.Zero
                    ? null
                    : Marshal.PtrToStringUni(entry.pWinStationName);
                results.Add((entry.SessionId, name, entry.State.ToString()));
            }
        }
        finally
        {
            Win32.WTSFreeMemory(pSessions);
        }

        return results;
    }

    // ── Individual WTS queries ───────────────────────────────────────────────

    private static string? QueryString(uint sessionId, Win32.WTS_INFO_CLASS infoClass)
    {
        if (!Win32.WTSQuerySessionInformationW(
                Win32.WTS_CURRENT_SERVER_HANDLE, sessionId, infoClass, out IntPtr buffer, out _))
            return null;

        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            Win32.WTSFreeMemory(buffer);
        }
    }

    private static SessionConnectState QueryConnectState(uint sessionId)
    {
        if (!Win32.WTSQuerySessionInformationW(
                Win32.WTS_CURRENT_SERVER_HANDLE, sessionId, Win32.WTS_INFO_CLASS.WTSConnectState,
                out IntPtr buffer, out _))
            return SessionConnectState.Unknown;

        try
        {
            int raw = Marshal.ReadInt32(buffer);
            return MapConnectState((Win32.WTS_CONNECTSTATE_CLASS)raw);
        }
        finally
        {
            Win32.WTSFreeMemory(buffer);
        }
    }

    private static bool QueryIsRemoteProtocol(uint sessionId, string? winStationName)
    {
        // WTSClientProtocolType: 0 = console, 1 = (reserved/legacy ICA), 2 = RDP.
        if (Win32.WTSQuerySessionInformationW(
                Win32.WTS_CURRENT_SERVER_HANDLE, sessionId, Win32.WTS_INFO_CLASS.WTSClientProtocolType,
                out IntPtr buffer, out _))
        {
            try
            {
                short protocol = Marshal.ReadInt16(buffer);
                if (protocol != 0) return true;
            }
            finally
            {
                Win32.WTSFreeMemory(buffer);
            }
        }

        // Fallback / cross-check: the console session's WinStation is literally named "Console";
        // anything else (typically "RDP-Tcp#N") is remote.
        return winStationName is not null
               && !winStationName.Equals("Console", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Returns null (undetermined) rather than throwing if the query fails or the OS
    /// doesn't populate SessionFlags — the evaluator treats null as locked (fail closed).</summary>
    private static bool? QueryIsLocked(uint sessionId)
    {
        if (!Win32.WTSQuerySessionInformationW(
                Win32.WTS_CURRENT_SERVER_HANDLE, sessionId, Win32.WTS_INFO_CLASS.WTSSessionInfoEx,
                out IntPtr buffer, out uint bytesReturned))
            return null;

        try
        {
            if (bytesReturned < Marshal.SizeOf<Win32.WTSINFOEX_W>()) return null;

            var info = Marshal.PtrToStructure<Win32.WTSINFOEX_W>(buffer);
            if (info.Level != 1) return null;

            return info.Data.SessionFlags switch
            {
                Win32.WTS_SESSIONSTATE_LOCK   => true,
                Win32.WTS_SESSIONSTATE_UNLOCK => false,
                _                             => null   // WTS_SESSIONSTATE_UNKNOWN or an unexpected value
            };
        }
        finally
        {
            Win32.WTSFreeMemory(buffer);
        }
    }

    /// <summary>
    /// True if an explorer.exe process is running in the given session. Uses the fully-managed
    /// <see cref="System.Diagnostics.Process.SessionId"/> property rather than a P/Invoke
    /// enumeration — reading a process's session ID is a lightweight query that does not require
    /// opening the process with any elevated access mask, so this works from LocalSystem across
    /// session boundaries with no additional privilege plumbing.
    /// </summary>
    private static bool IsShellRunning(int sessionId)
    {
        foreach (var process in System.Diagnostics.Process.GetProcessesByName("explorer"))
        {
            using (process)
            {
                try
                {
                    if (process.SessionId == sessionId) return true;
                }
                catch
                {
                    // Process exited between enumeration and the SessionId read — ignore and continue.
                }
            }
        }
        return false;
    }

    private static SessionConnectState MapConnectState(Win32.WTS_CONNECTSTATE_CLASS state) => state switch
    {
        Win32.WTS_CONNECTSTATE_CLASS.WTSActive       => SessionConnectState.Active,
        Win32.WTS_CONNECTSTATE_CLASS.WTSConnected    => SessionConnectState.Connected,
        Win32.WTS_CONNECTSTATE_CLASS.WTSConnectQuery => SessionConnectState.ConnectQuery,
        Win32.WTS_CONNECTSTATE_CLASS.WTSShadow       => SessionConnectState.Shadow,
        Win32.WTS_CONNECTSTATE_CLASS.WTSDisconnected => SessionConnectState.Disconnected,
        Win32.WTS_CONNECTSTATE_CLASS.WTSIdle         => SessionConnectState.Idle,
        Win32.WTS_CONNECTSTATE_CLASS.WTSListen       => SessionConnectState.Listen,
        Win32.WTS_CONNECTSTATE_CLASS.WTSReset        => SessionConnectState.Reset,
        Win32.WTS_CONNECTSTATE_CLASS.WTSDown         => SessionConnectState.Down,
        Win32.WTS_CONNECTSTATE_CLASS.WTSInit         => SessionConnectState.Init,
        _                                             => SessionConnectState.Unknown
    };
}
