using System.Runtime.InteropServices;
using System.Security.Principal;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Production path: asks the Helper for <see cref="InteractiveSessionInfo"/> over the control
/// pipe. Only the Helper (LocalSystem, Session 0) can determine another session's lock state —
/// see <c>SessionInspector</c> in the Helper project and its remarks on why this can't be done
/// in-process by Core's own virtual service account.
/// </summary>
internal sealed class HelperSessionInfoProvider : ISessionInfoProvider
{
    private readonly HelperClient _helper;

    internal HelperSessionInfoProvider(HelperClient helper) => _helper = helper;

    public async Task<InteractiveSessionInfo> GetSessionInfoAsync(
        int targetSessionId, string expectedUserSid, CancellationToken cancellationToken)
    {
        var cmd = new GetInteractiveSessionInfoCommand
        {
            RequestId = Guid.NewGuid(),
            TargetSessionId = targetSessionId,
            ExpectedUserSid = expectedUserSid
        };

        try
        {
            HelperResult result = await _helper
                .SendCommandAsync(cmd, null, cancellationToken).ConfigureAwait(false);

            if (result.Success && result.SessionInfo is not null)
                return result.SessionInfo;

            return InteractiveSessionInfo.Unavailable(
                result.Error ?? "The Helper did not return session information.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Fail closed: if we can't ask the Helper, we cannot safely conclude UI is displayable.
            return InteractiveSessionInfo.Unavailable(
                $"Could not reach the Helper to determine session availability: {ex.Message}");
        }
    }

    public async Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken)
    {
        var cmd = new GetInteractiveSessionInfoCommand
        {
            RequestId = Guid.NewGuid(), TargetSessionId = -1, ExpectedUserSid = string.Empty
        };
        try
        {
            HelperResult result = await _helper.SendCommandAsync(cmd, null, cancellationToken)
                .ConfigureAwait(false);
            return result.Success && result.SessionInfo is not null
                ? result.SessionInfo
                : InteractiveSessionInfo.Unavailable(result.Error ?? "Helper diagnostic query failed.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return InteractiveSessionInfo.Unavailable($"Could not reach the Helper: {ex.Message}");
        }
    }
}

/// <summary>
/// No-Helper dev-mode fallback: Core is running interactively, in the same session it needs to
/// report on, so it can check directly instead of delegating. Uses the well-known
/// "OpenDesktop(Default) then try SwitchDesktop" idiom for lock detection — this works precisely
/// because it is being called from a process already inside the target session (unlike the
/// Helper, which is not, and therefore needs <c>WTSSessionInfoEx</c> instead; see design §6.2).
/// </summary>
internal sealed class LocalSessionInfoProvider : ISessionInfoProvider
{
    private const uint DESKTOP_READOBJECTS = 0x0001;
    private const int  UOI_NAME            = 2;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool GetUserObjectInformationW(
        IntPtr hObj, int nIndex, byte[]? pvInfo, int nLength, out int lpnLengthNeeded);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    public Task<InteractiveSessionInfo> GetSessionInfoAsync(
        int targetSessionId, string expectedUserSid, CancellationToken cancellationToken)
    {
        int currentSessionId = CurrentSessionId();
        string currentSid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        if (targetSessionId != currentSessionId
            || !string.Equals(expectedUserSid, currentSid, StringComparison.OrdinalIgnoreCase))
            return Task.FromResult(InteractiveSessionInfo.Unavailable(
                "The requested session/SID does not match the local development process."));

        var facts = new SessionRawFacts
        {
            SessionId        = currentSessionId,
            SessionExists    = true,
            UserName         = Environment.UserName,
            DomainName       = Environment.UserDomainName,
            // SESSIONNAME is set by Windows for every interactive logon: "Console" for the
            // physical console, "RDP-Tcp#N" for a remote session — no P/Invoke required.
            WinStationName   = Environment.GetEnvironmentVariable("SESSIONNAME"),
            ConnectState     = SessionConnectState.Active,   // we ARE running interactively
            IsRemoteProtocol = IsRemoteSessionName(Environment.GetEnvironmentVariable("SESSIONNAME")),
            IsLocked         = QueryIsLockedLocally(),
            // Core is itself the interactive process; by definition there is a shell/desktop
            // session for it to be running in.
            ShellRunning     = true
        };

        return Task.FromResult(SessionAvailabilityEvaluator.Evaluate(facts));
    }

    public Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken)
    {
        string sid = WindowsIdentity.GetCurrent().User?.Value ?? string.Empty;
        return GetSessionInfoAsync(CurrentSessionId(), sid, cancellationToken);
    }

    private static int CurrentSessionId()
    {
        try { return System.Diagnostics.Process.GetCurrentProcess().SessionId; }
        catch { return -1; }
    }

    private static bool IsRemoteSessionName(string? sessionName)
        => sessionName is not null && !sessionName.Equals("Console", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Reads the name of the currently-active ("input") desktop WITHOUT switching to it —
    /// deliberately side-effect-free. When the workstation is locked, the active desktop is
    /// Winlogon's secure lock-screen desktop, not <c>"Default"</c>. This is the standard
    /// unprivileged way an interactive process detects its OWN session's lock state; it does not
    /// work cross-session, which is exactly why the Helper needs <c>WTSSessionInfoEx</c> instead
    /// for the production path (design §6.2).
    /// <para>
    /// Deliberately does NOT use <c>OpenDesktop("Default")</c> + <c>SwitchDesktop</c> — that
    /// idiom actually switches the visible desktop as a side effect, which would rip focus away
    /// from another in-flight request's own dedicated approval desktop
    /// (<see cref="WpfApproval"/> creates one per request). Any active desktop other than
    /// <c>"Default"</c> — including one of our own approval desktops — is conservatively treated
    /// as "cannot determine, not Default" rather than specifically "locked"; either way the
    /// evaluator's fail-closed handling of an undetermined lock state means a second concurrent
    /// request simply queues a little longer until the first approval finishes, not that anything
    /// gets torn down.
    /// </para>
    /// </summary>
    private static bool? QueryIsLockedLocally()
    {
        IntPtr hDesktop = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
        if (hDesktop == IntPtr.Zero) return null;   // undetermined — evaluator fails closed

        try
        {
            // First call to learn the required buffer size.
            GetUserObjectInformationW(hDesktop, UOI_NAME, null, 0, out int needed);
            if (needed <= 0) return null;

            var buffer = new byte[needed];
            if (!GetUserObjectInformationW(hDesktop, UOI_NAME, buffer, buffer.Length, out _))
                return null;

            string name = System.Text.Encoding.Unicode.GetString(buffer).TrimEnd('\0');
            return !name.Equals("Default", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CloseDesktop(hDesktop);
        }
    }
}
