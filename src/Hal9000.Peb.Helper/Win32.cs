using System.Runtime.InteropServices;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Win32 P/Invoke declarations for the Helper's token-acquisition and process-launch operations.
/// This is the ONLY file in the Helper that touches the Windows API surface directly.
/// No business logic, no policy, no parsing of client data lives here.
/// </summary>
internal static class Win32
{
    // ── Process-creation flags ────────────────────────────────────────────────
    internal const uint CREATE_NO_WINDOW           = 0x08000000;
    internal const uint STARTF_USESTDHANDLES       = 0x00000100;
    internal const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
    internal const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    internal static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = new(0x00020002);

    // ── LoadUserProfile flags ─────────────────────────────────────────────────
    internal const uint PI_NOUI = 0x00000001;

    // ── Handle / synchronisation constants ───────────────────────────────────
    internal const uint HANDLE_FLAG_INHERIT  = 0x00000001;
    internal const uint GENERIC_READ         = 0x80000000;
    internal const uint GENERIC_WRITE        = 0x40000000;
    internal const uint FILE_SHARE_READ      = 0x00000001;
    internal const uint FILE_SHARE_WRITE     = 0x00000002;
    internal const uint OPEN_EXISTING        = 3;
    internal const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
    internal static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);
    internal const uint INFINITE             = 0xFFFFFFFF;
    internal const uint WAIT_OBJECT_0        = 0x00000000;
    internal const uint WAIT_TIMEOUT         = 0x00000102;

    // ── Token access rights ───────────────────────────────────────────────────
    internal const uint TOKEN_ALL_ACCESS     = 0x000F01FF;

    // ── Process access rights ─────────────────────────────────────────────────
    internal const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    // ── WTS server handle sentinel (wtsapi32.dll treats NULL as "this server") ──
    internal static readonly IntPtr WTS_CURRENT_SERVER_HANDLE = IntPtr.Zero;

    // ── WTSINFOEX_LEVEL1_W fixed-length field sizes (per Win32 wtsapi32.h) ──────
    private const int WINSTATIONNAME_LENGTH = 32;
    private const int USERNAME_LENGTH       = 20;
    private const int DOMAIN_LENGTH         = 17;

    // ── Session lock-state flags (WTSSessionInfoEx -> WTSINFOEX_LEVEL1_W.SessionFlags) ──
    internal const int WTS_SESSIONSTATE_UNKNOWN = -1;
    internal const int WTS_SESSIONSTATE_LOCK    = 0;
    internal const int WTS_SESSIONSTATE_UNLOCK  = 1;

    // ── Enumerations ──────────────────────────────────────────────────────────

    /// <summary>WTS_INFO_CLASS — only the members Phase 6 actually uses.</summary>
    internal enum WTS_INFO_CLASS
    {
        WTSUserName        = 5,
        WTSWinStationName  = 6,
        WTSDomainName      = 7,
        WTSConnectState    = 8,
        WTSClientProtocolType = 16,
        WTSSessionInfoEx   = 25
    }

    /// <summary>WTS_CONNECTSTATE_CLASS.</summary>
    internal enum WTS_CONNECTSTATE_CLASS
    {
        WTSActive,
        WTSConnected,
        WTSConnectQuery,
        WTSShadow,
        WTSDisconnected,
        WTSIdle,
        WTSListen,
        WTSReset,
        WTSDown,
        WTSInit
    }

    internal enum TOKEN_INFORMATION_CLASS
    {
        TokenUser = 1,
        /// <summary>Default owner SID assigned to objects the token's process creates without
        /// an explicit security descriptor.</summary>
        TokenOwner = 4,
        /// <summary>Default DACL assigned to objects the token's process creates without an
        /// explicit security descriptor and without inheritable ACEs from a parent container.</summary>
        TokenDefaultDacl = 6,
        TokenSessionId = 12,
        /// <summary>Retrieves the linked elevated token from a UAC split-token pair.</summary>
        TokenLinkedToken = 19
    }

    internal enum SECURITY_IMPERSONATION_LEVEL
    {
        SecurityAnonymous      = 0,
        SecurityIdentification = 1,
        SecurityImpersonation  = 2,
        SecurityDelegation     = 3
    }

    internal enum TOKEN_TYPE
    {
        TokenPrimary       = 1,
        TokenImpersonation = 2
    }

    // ── Structures ────────────────────────────────────────────────────────────

    [StructLayout(LayoutKind.Sequential)]
    internal struct SECURITY_ATTRIBUTES
    {
        public int    nLength;
        public IntPtr lpSecurityDescriptor;
        [MarshalAs(UnmanagedType.Bool)]
        public bool   bInheritHandle;
    }

    /// <summary>STARTUPINFOW for Unicode CreateProcessAsUserW.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct STARTUPINFOW
    {
        public int     cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int     dwX;
        public int     dwY;
        public int     dwXSize;
        public int     dwYSize;
        public int     dwXCountChars;
        public int     dwYCountChars;
        public int     dwFillAttribute;
        public uint    dwFlags;
        public short   wShowWindow;
        public short   cbReserved2;
        public IntPtr  lpReserved2;
        public IntPtr  hStdInput;
        public IntPtr  hStdOutput;
        public IntPtr  hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int    dwProcessId;
        public int    dwThreadId;
    }

    /// <summary>
    /// PROFILEINFO (userenv.h). <see cref="lpUserName"/> must be the bare account name (no
    /// domain prefix) — LoadUserProfileW resolves the domain from the token itself.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct PROFILEINFO
    {
        public int     dwSize;
        public uint    dwFlags;
        public string? lpUserName;
        public string? lpProfilePath;
        public string? lpDefaultPath;
        public string? lpServerName;
        public string? lpPolicyPath;
        public IntPtr  hProfile;
    }

    /// <summary>Returned by GetTokenInformation(TokenLinkedToken).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TOKEN_LINKED_TOKEN
    {
        public IntPtr LinkedToken;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOEXW
    {
        public STARTUPINFOW StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SID_AND_ATTRIBUTES
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct TOKEN_USER
    {
        public SID_AND_ATTRIBUTES User;
    }

    /// <summary>TOKEN_OWNER — used with SetTokenInformation(TokenOwner). <c>Owner</c> is a raw
    /// PSID buffer (the binary form of a SecurityIdentifier), not a managed object.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TOKEN_OWNER
    {
        public IntPtr Owner;
    }

    /// <summary>TOKEN_DEFAULT_DACL — used with SetTokenInformation(TokenDefaultDacl).
    /// <c>DefaultDacl</c> is a raw ACL buffer (the binary form of a DiscretionaryAcl).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct TOKEN_DEFAULT_DACL
    {
        public IntPtr DefaultDacl;
    }

    /// <summary>
    /// WTSINFOEX_LEVEL1_W (per wtsapi32.h) — the ONLY level WTSQuerySessionInformation actually
    /// returns for WTSSessionInfoEx, so it is safe to flatten the native union directly into this
    /// struct rather than modeling the union generically. <see cref="SessionFlags"/> is the whole
    /// reason Phase 6 needs this API at all: it is the one documented way for a service running
    /// outside the target session (the Helper, in Session 0) to learn whether that session's
    /// workstation is locked. Fixed-length fields must stay in this exact order/size.
    /// </summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct WTSINFOEX_LEVEL1_W
    {
        public int SessionId;
        public int SessionState;   // WTS_CONNECTSTATE_CLASS
        public int SessionFlags;   // WTS_SESSIONSTATE_LOCK / _UNLOCK / _UNKNOWN

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = WINSTATIONNAME_LENGTH)]
        public string WinStationName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = USERNAME_LENGTH + 1)]
        public string UserName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = DOMAIN_LENGTH)]
        public string DomainName;

        public long LogonTime;
        public long ConnectTime;
        public long DisconnectTime;
        public long LastInputTime;
        public long CurrentTime;

        public int IncomingBytes;
        public int OutgoingBytes;
        public int IncomingFrames;
        public int OutgoingFrames;
        public int IncomingCompressedBytes;
        public int OutgoingCompressedBytes;
    }

    /// <summary>WTSINFOEXW, flattened: the native union's only real-world variant is Level 1.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct WTSINFOEX_W
    {
        public int Level;
        public WTSINFOEX_LEVEL1_W Data;
    }

    /// <summary>WTS_SESSION_INFOW — one entry from <see cref="WTSEnumerateSessionsW"/>.
    /// <see cref="pWinStationName"/> is a separately-allocated LPWSTR, not an inline buffer —
    /// marshal it with <see cref="Marshal.PtrToStringUni(IntPtr)"/>, not as a string field.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct WTS_SESSION_INFO
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    // ── kernel32.dll ─────────────────────────────────────────────────────────

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreatePipe(
        out IntPtr              hReadPipe,
        out IntPtr              hWritePipe,
        ref SECURITY_ATTRIBUTES lpPipeAttributes,
        int                     nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool SetHandleInformation(
        IntPtr hObject,
        uint   dwMask,
        uint   dwFlags);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern IntPtr CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        ref SECURITY_ATTRIBUTES securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool InitializeProcThreadAttributeList(
        IntPtr attributeList, int attributeCount, uint flags, ref IntPtr size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool UpdateProcThreadAttribute(
        IntPtr attributeList, uint flags, IntPtr attribute, IntPtr value,
        IntPtr size, IntPtr previousValue, IntPtr returnSize);

    [DllImport("kernel32.dll")]
    internal static extern void DeleteProcThreadAttributeList(IntPtr attributeList);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    /// <summary>Opens a process for the sole purpose of resolving its image path (see
    /// <see cref="Hal9000.Peb.Helper.ClientImageResolver"/>). LocalSystem's own default access to
    /// other logon sessions' processes is what makes this succeed where Core's virtual account
    /// cannot — no SeDebugPrivilege dance required.</summary>
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool QueryFullProcessImageNameW(
        IntPtr hProcess, uint dwFlags, char[] lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    /// <summary>
    /// Returns the session ID of the console session attached to the physical console.
    /// Returns <c>0xFFFFFFFF</c> when no session is attached (e.g. Fast User Switching in progress).
    /// </summary>
    [DllImport("kernel32.dll")]
    internal static extern uint WTSGetActiveConsoleSessionId();

    // ── wtsapi32.dll ─────────────────────────────────────────────────────────

    /// <summary>
    /// Obtains the primary access token of the logged-on user for the specified session.
    /// Requires SE_TCB_PRIVILEGE (held by LocalSystem).
    /// </summary>
    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WTSQueryUserToken(uint SessionId, out IntPtr phToken);

    /// <summary>
    /// Phase 6: reads session-state facts (lock state, connect state, WinStation name, user
    /// identity) for an arbitrary session ID — this is what lets a LocalSystem service determine
    /// facts about the interactive session it does not itself run inside. No special privilege
    /// beyond LocalSystem's default reach is required for these read-only classes.
    /// </summary>
    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WTSQuerySessionInformationW(
        IntPtr hServer, uint sessionId, WTS_INFO_CLASS wtsInfoClass,
        out IntPtr ppBuffer, out uint pBytesReturned);

    /// <summary>Frees a buffer returned by <see cref="WTSQuerySessionInformationW"/> or
    /// <see cref="WTSEnumerateSessionsW"/>.</summary>
    [DllImport("wtsapi32.dll")]
    internal static extern void WTSFreeMemory(IntPtr pMemory);

    /// <summary>Enumerates all sessions on this machine (diagnostics use only — the availability
    /// decision itself targets one specific session via <c>WTSGetActiveConsoleSessionId</c> and
    /// does not need the full list).</summary>
    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool WTSEnumerateSessionsW(
        IntPtr hServer, int Reserved, int Version, out IntPtr ppSessionInfo, out int pCount);

    // ── advapi32.dll ─────────────────────────────────────────────────────────

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetTokenInformation(
        IntPtr                  TokenHandle,
        TOKEN_INFORMATION_CLASS TokenInformationClass,
        IntPtr                  TokenInformation,
        int                     TokenInformationLength,
        out int                 ReturnLength);

    /// <summary>
    /// Sets TokenOwner/TokenDefaultDacl (among other classes) on a primary token. The kernel
    /// copies the pointed-to SID/ACL data into the token itself, so the caller's buffer can be
    /// freed immediately after this call returns.
    /// </summary>
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool SetTokenInformation(
        IntPtr                  TokenHandle,
        TOKEN_INFORMATION_CLASS TokenInformationClass,
        IntPtr                  TokenInformation,
        int                     TokenInformationLength);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DuplicateTokenEx(
        IntPtr                       hExistingToken,
        uint                         dwDesiredAccess,
        IntPtr                       lpTokenAttributes,
        SECURITY_IMPERSONATION_LEVEL ImpersonationLevel,
        TOKEN_TYPE                   TokenType,
        out IntPtr                   phNewToken);

    /// <summary>
    /// Creates a new process running in the security context of <paramref name="hToken"/>.
    /// Requires SE_ASSIGNPRIMARYTOKEN_PRIVILEGE + SE_INCREASE_QUOTA_PRIVILEGE (both held by LocalSystem).
    /// </summary>
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreateProcessAsUserW(
        IntPtr               hToken,
        string?              lpApplicationName,
        string?              lpCommandLine,
        IntPtr               lpProcessAttributes,
        IntPtr               lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint                 dwCreationFlags,
        IntPtr               lpEnvironment,
        string?              lpCurrentDirectory,
        ref STARTUPINFOW     lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreateProcessAsUserExtendedW(
        IntPtr hToken,
        string? lpApplicationName,
        string? lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref STARTUPINFOEXW lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    // ── userenv.dll ──────────────────────────────────────────────────────────
    // Both calls below are what CreateProcessAsUserW itself does not do: without them the
    // spawned process's env block (USERPROFILE, APPDATA, TEMP, …) is inherited from the
    // CALLING process — LocalSystem, running the Helper — not built for the impersonated user.
    // See ProcessLauncher.LaunchCoreAsync for the real bug this fixes (env vars all resolved to
    // C:\Windows\System32\config\systemprofile regardless of which user's token was used).

    /// <summary>
    /// Loads the specified user's registry hive so profile-dependent APIs (DPAPI CurrentUser
    /// scope among them) work correctly for a process launched under their token. Requires
    /// SE_RESTORE_PRIVILEGE + SE_BACKUP_PRIVILEGE (both held by LocalSystem). Must be paired
    /// with <see cref="UnloadUserProfile"/> once the launched process no longer needs it.
    /// </summary>
    [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool LoadUserProfileW(IntPtr hToken, ref PROFILEINFO lpProfileInfo);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool UnloadUserProfile(IntPtr hToken, IntPtr hProfile);

    /// <summary>
    /// Builds a correct per-user environment block (USERPROFILE, APPDATA, PATH, etc.) from the
    /// token, for use as CreateProcessAsUserW's <c>lpEnvironment</c> (with
    /// <see cref="CREATE_UNICODE_ENVIRONMENT"/> set in dwCreationFlags). Must be paired with
    /// <see cref="DestroyEnvironmentBlock"/>.
    /// </summary>
    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);
}
