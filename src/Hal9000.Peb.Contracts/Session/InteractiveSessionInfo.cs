namespace Hal9000.Peb.Contracts.Session;

/// <summary>
/// Phase 6: the policy verdict on whether the approval UI can be shown right now, and why.
/// Produced exclusively by <see cref="SessionAvailabilityEvaluator.Evaluate"/> from
/// <see cref="SessionRawFacts"/> gathered by a platform-specific provider (the Helper's
/// <c>SessionInspector</c> for the production path, <c>LocalSessionInfoProvider</c> for the
/// no-Helper dev-mode fallback). Nothing here does its own Windows API calls — that separation is
/// what makes the availability decision itself unit-testable without mocking P/Invoke.
/// </summary>
public sealed record InteractiveSessionInfo
{
    public int SessionId { get; init; } = -1;
    public string? UserName { get; init; }
    public string? DomainName { get; init; }

    public bool IsLoggedIn { get; init; }
    public bool IsActive { get; init; }
    public bool IsConsole { get; init; }
    public bool IsRemote { get; init; }
    public bool IsDisconnected { get; init; }
    public bool IsLocked { get; init; }
    public bool IsUnlocked { get; init; }
    public bool ShellRunning { get; init; }

    /// <summary>The single field the approval dispatch path actually gates on. Everything else on
    /// this object is context for logs, diagnostics, and audit — not independently authoritative.
    /// Deliberately conservative: only <see langword="true"/> when every precondition is
    /// affirmatively satisfied. Any uncertainty resolves to <see langword="false"/>.</summary>
    public bool CanDisplayUi { get; init; }

    /// <summary>Human-readable reason UI cannot be displayed right now; <see langword="null"/>
    /// when <see cref="CanDisplayUi"/> is <see langword="true"/>.</summary>
    public string? UnavailableReason { get; init; }

    public InteractiveSessionAvailability Availability { get; init; } = InteractiveSessionAvailability.Unknown;

    public DateTimeOffset CheckedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    /// <summary>A conservative, "nothing is known" default — used when a provider fails outright
    /// (e.g. the Helper is unreachable). Never <see cref="CanDisplayUi"/>.</summary>
    public static InteractiveSessionInfo Unavailable(string reason) => new()
    {
        SessionId          = -1,
        Availability       = InteractiveSessionAvailability.Unknown,
        CanDisplayUi       = false,
        UnavailableReason  = reason
    };
}

/// <summary>Coarse-grained classification of why (or whether) the approval UI can be shown.
/// Kept separate from the individual boolean flags on <see cref="InteractiveSessionInfo"/> because
/// logs and diagnostics want one clean label, not six booleans to interpret.</summary>
public enum InteractiveSessionAvailability
{
    /// <summary>No session at all — the machine is powered on with nobody logged in anywhere.</summary>
    None,

    /// <summary>The target session does not exist / has been logged off.</summary>
    LoggedOff,

    /// <summary>Someone is logged in but the workstation is locked.</summary>
    Locked,

    /// <summary>Logged in, unlocked, active, has a shell, can display UI. The "go" state.</summary>
    ActiveUnlocked,

    /// <summary>Session exists but is disconnected (console session with nobody physically
    /// present after a remote takeover, or similar).</summary>
    Disconnected,

    /// <summary>An RDP/remote session that is disconnected.</summary>
    RemoteDisconnected,

    /// <summary>No session is attached to the physical console at all (e.g. Fast User Switching,
    /// or the machine is being administered headlessly).</summary>
    Headless,

    /// <summary>A session exists and is nominally active but has no interactive shell
    /// (explorer.exe) running in it — nothing to draw a window on top of.</summary>
    ShellUnavailable,

    /// <summary>Every other check passed but UI display was still determined to be unsafe/
    /// impossible (reserved for future, more granular checks).</summary>
    CannotDisplayUi,

    /// <summary>The provider could not conclusively determine session state (e.g. the lock-state
    /// query failed). Treated as NOT displayable — fail closed, never fail open.</summary>
    Unknown
}

/// <summary>Windows Terminal Services connect state (<c>WTS_CONNECTSTATE_CLASS</c>), reproduced
/// here so the pure evaluator doesn't need to reference the Win32 enum directly.</summary>
public enum SessionConnectState
{
    Unknown,
    Active,
    Connected,
    ConnectQuery,
    Shadow,
    Disconnected,
    Idle,
    Listen,
    Reset,
    Down,
    Init
}

/// <summary>
/// Raw, unopinionated facts about one session, gathered by a platform-specific provider. Every
/// field is exactly what the OS reported — no policy judgment happens here. This is the seam that
/// keeps <see cref="SessionAvailabilityEvaluator"/> testable without touching a single Windows API:
/// tests construct instances of this class by hand.
/// </summary>
public sealed record SessionRawFacts
{
    /// <summary>-1 when <see cref="SessionExists"/> is <see langword="false"/>.</summary>
    public int SessionId { get; init; } = -1;

    /// <summary>False when there is no session to report on at all (e.g.
    /// <c>WTSGetActiveConsoleSessionId</c> returned <c>0xFFFFFFFF</c>).</summary>
    public bool SessionExists { get; init; }

    public string? UserName { get; init; }
    public string? DomainName { get; init; }

    /// <summary>Raw WinStation name as Windows reports it, e.g. <c>"Console"</c> or
    /// <c>"RDP-Tcp#3"</c>. Used only for diagnostics; <see cref="IsRemoteProtocol"/> is what the
    /// evaluator actually keys off.</summary>
    public string? WinStationName { get; init; }

    public SessionConnectState ConnectState { get; init; } = SessionConnectState.Unknown;

    /// <summary>True when the session's client protocol is a remote one (RDP/ICA), false for the
    /// physical console.</summary>
    public bool IsRemoteProtocol { get; init; }

    /// <summary>
    /// Tri-state lock status: <see langword="true"/> locked, <see langword="false"/> unlocked,
    /// <see langword="null"/> when the provider could not determine it. The evaluator treats
    /// <see langword="null"/> the same as locked (fail closed) — see design rationale in
    /// <see cref="SessionAvailabilityEvaluator"/>.
    /// </summary>
    public bool? IsLocked { get; init; }

    /// <summary>True if an interactive shell (explorer.exe) was found running in this session.</summary>
    public bool ShellRunning { get; init; }

    /// <summary>Set when gathering facts itself failed partway (e.g. one WTS call threw). Surfaced
    /// verbatim in <see cref="InteractiveSessionInfo.UnavailableReason"/> for diagnosability.</summary>
    public string? DetectionError { get; init; }
}

/// <summary>
/// Turns <see cref="SessionRawFacts"/> into the <see cref="InteractiveSessionInfo"/> policy verdict.
/// This is the ONLY place the "can we safely show UI" decision is made — both the Helper's
/// production WTS-based provider and Core's no-Helper dev-mode fallback funnel through here so
/// behavior is identical regardless of which path gathered the facts.
/// <para>
/// Ordering matters and is deliberately conservative (design instruction: "prefer explicit denial
/// or queueing over unsafe assumptions"). Checks run most-fundamental-first: does the session exist,
/// is it connected, is it locked, do we even know if it's locked, does it have a shell. Any single
/// failed check is enough to deny display — this is not a scoring system, it's a gate.
/// </para>
/// </summary>
public static class SessionAvailabilityEvaluator
{
    public static InteractiveSessionInfo Evaluate(SessionRawFacts facts, DateTimeOffset? nowUtc = null)
    {
        DateTimeOffset now = nowUtc ?? DateTimeOffset.UtcNow;

        // ── 1. No session at all. ────────────────────────────────────────────────
        if (!facts.SessionExists || facts.SessionId < 0)
        {
            return Build(facts, now, InteractiveSessionAvailability.LoggedOff,
                isLoggedIn: false, isActive: false, isLocked: false, isUnlocked: false,
                canDisplayUi: false,
                reason: facts.DetectionError ?? "No interactive session is currently logged on.");
        }

        // ── 2. Detection itself failed partway — fail closed, not open. ─────────
        if (facts.DetectionError is not null)
        {
            return Build(facts, now, InteractiveSessionAvailability.Unknown,
                isLoggedIn: true, isActive: false, isLocked: true, isUnlocked: false,
                canDisplayUi: false,
                reason: $"Session detection failed: {facts.DetectionError}. Treating as unavailable.");
        }

        // ── 3. Disconnected sessions (console or remote). ───────────────────────
        if (facts.ConnectState == SessionConnectState.Disconnected)
        {
            var availability = facts.IsRemoteProtocol
                ? InteractiveSessionAvailability.RemoteDisconnected
                : InteractiveSessionAvailability.Disconnected;
            string what = facts.IsRemoteProtocol ? "remote (RDP) session" : "console session";

            return Build(facts, now, availability,
                isLoggedIn: true, isActive: false, isLocked: true, isUnlocked: false,
                canDisplayUi: false,
                reason: $"The {what} is disconnected — nobody is actively viewing it.");
        }

        // ── 4. Locked (or undetermined, which we treat as locked). ─────────────
        if (facts.IsLocked != false)
        {
            bool undetermined = facts.IsLocked is null;
            return Build(facts, now,
                undetermined ? InteractiveSessionAvailability.Unknown : InteractiveSessionAvailability.Locked,
                isLoggedIn: true, isActive: facts.ConnectState == SessionConnectState.Active,
                isLocked: true, isUnlocked: false,
                canDisplayUi: false,
                reason: undetermined
                    ? "Could not determine whether the workstation is locked; treating as locked (fail closed)."
                    : "The workstation is locked.");
        }

        // ── 5. No interactive shell — nothing to draw a window on top of. ──────
        if (!facts.ShellRunning)
        {
            return Build(facts, now, InteractiveSessionAvailability.ShellUnavailable,
                isLoggedIn: true, isActive: facts.ConnectState == SessionConnectState.Active,
                isLocked: false, isUnlocked: true,
                canDisplayUi: false,
                reason: "No interactive shell (explorer.exe) was found running in the session.");
        }

        // ── 6. Connected but not the "Active" connect state (e.g. ConnectQuery, Idle). ──
        if (facts.ConnectState != SessionConnectState.Active)
        {
            return Build(facts, now, InteractiveSessionAvailability.Headless,
                isLoggedIn: true, isActive: false, isLocked: false, isUnlocked: true,
                canDisplayUi: false,
                reason: $"The session is not in an active connect state (state: {facts.ConnectState}).");
        }

        // ── 7. Everything checks out. ───────────────────────────────────────────
        return Build(facts, now, InteractiveSessionAvailability.ActiveUnlocked,
            isLoggedIn: true, isActive: true, isLocked: false, isUnlocked: true,
            canDisplayUi: true, reason: null);
    }

    private static InteractiveSessionInfo Build(
        SessionRawFacts facts, DateTimeOffset now, InteractiveSessionAvailability availability,
        bool isLoggedIn, bool isActive, bool isLocked, bool isUnlocked, bool canDisplayUi, string? reason)
        => new()
        {
            SessionId          = facts.SessionId,
            UserName           = facts.UserName,
            DomainName         = facts.DomainName,
            IsLoggedIn         = isLoggedIn,
            IsActive           = isActive,
            IsConsole          = facts.SessionExists && !facts.IsRemoteProtocol,
            IsRemote           = facts.SessionExists && facts.IsRemoteProtocol,
            IsDisconnected     = facts.ConnectState == SessionConnectState.Disconnected,
            IsLocked           = isLocked,
            IsUnlocked         = isUnlocked,
            ShellRunning       = facts.ShellRunning,
            CanDisplayUi       = canDisplayUi,
            UnavailableReason  = reason,
            Availability       = availability,
            CheckedAtUtc       = now
        };
}

/// <summary>
/// Asks "what is the interactive session's state right now?" without specifying how. Two
/// implementations: a Helper-backed one (Core, production, asks the Helper over the control pipe
/// because only the Helper — LocalSystem — can inspect another session's lock state) and a local
/// one (Core, dev-mode fallback with no Helper, checks its own session directly since it's already
/// running interactively inside it).
/// </summary>
public interface ISessionInfoProvider
{
    /// <summary>Inspect exactly the authenticated client session. Implementations must not
    /// substitute another console or RDP session when the target is unavailable.</summary>
    Task<InteractiveSessionInfo> GetSessionInfoAsync(
        int targetSessionId, string expectedUserSid, CancellationToken cancellationToken);

    /// <summary>Best-effort operator diagnostics only. Never used to authorize a request.</summary>
    Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken);
}
