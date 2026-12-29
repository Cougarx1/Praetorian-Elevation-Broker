using Hal9000.Peb.Contracts;

#if PEB_INSTALLER
namespace Hal9000.Peb.Installer;
#else
namespace Hal9000.Peb.Core;
#endif

/// <summary>
/// Phase 3 configuration model (design §7.11). Loaded by <see cref="PebConfigLoader"/> from
/// <c>peb-config.json</c> adjacent to the executable or from
/// <c>%ProgramData%\HAL9000PEB\peb-config.json</c> in production.
/// <para>
/// Phase 4 adds: write-restriction to the service SID so medium-IL clients cannot tamper with
/// the config, schema-version migration, and Authenticode enforcement in the client registry.
/// </para>
/// </summary>
public sealed class PebConfig
{
    /// <summary>Explicit runtime posture. Installed services require "production" and reject
    /// all development identity bypasses; interactive builds default to "development".</summary>
    public string Mode { get; set; } = "development";
    /// <summary>
    /// Directory where <c>audit.jsonl</c> is written. Defaults to the executable directory so
    /// dev builds work out-of-the-box. Production deployments set this to a write-restricted
    /// path under <c>%ProgramData%\HAL9000PEB</c>.
    /// </summary>
    public string AuditDirectory { get; set; } = AppContext.BaseDirectory;

    /// <summary>Write audit events to the Windows Event Log (Application log, source "HAL9000PEB").</summary>
    public bool EnableEventLog { get; set; } = true;

    /// <summary>Write audit events to the ETW "HAL9000-PEB" provider.</summary>
    public bool EnableEtw { get; set; } = true;

    /// <summary>
    /// Run arguments and output through <see cref="PatternSecretRedactor"/> before persistence.
    /// Disable only for diagnostic troubleshooting; never disable in production.
    /// </summary>
    public bool EnableSecretRedaction { get; set; } = true;

    /// <summary>Execution defaults — timeout, output cap, etc.</summary>
    public PebDefaultsConfig Defaults { get; set; } = new();

    /// <summary>Phase 6: approval-queue behavior when no displayable session is available.</summary>
    public ApprovalQueueConfig ApprovalQueue { get; set; } = new();

    /// <summary>Phase 6: request rate-limiting guardrails.</summary>
    public RateLimitConfig RateLimit { get; set; } = new();

    /// <summary>
    /// Registered AI client definitions. Replaces the hard-coded demo client entry in
    /// <see cref="ClientRegistry"/>. Must contain at least one entry; if absent the loader
    /// seeds the demo client automatically.
    /// </summary>
    public List<ClientRegistration> Clients { get; set; } = [];
}

/// <summary>Per-execution defaults surfaced from <see cref="PebConfig"/>.</summary>
public sealed class PebDefaultsConfig
{
    /// <summary>Default execution timeout in seconds. Passed to the executor via <c>ExecRequest.TimeoutSeconds</c>.</summary>
    public int TimeoutSeconds { get; set; } = 120;

    /// <summary>Maximum bytes of combined stdout + stderr captured per execution before truncation.</summary>
    public long MaxOutputBytes { get; set; } = 16L * 1024 * 1024;  // 16 MB
}

/// <summary>
/// Phase 6: how long — and how often — the broker retries when no interactive, unlocked,
/// display-capable session is available for the approval UI. See <see cref="SessionQueueGate"/>.
/// </summary>
public sealed class ApprovalQueueConfig
{
    /// <summary>How often to re-check session availability while a request is queued.</summary>
    public int PollIntervalSeconds { get; set; } = 3;

    /// <summary>Maximum time a request waits for a displayable session before the broker gives up
    /// and returns <c>DenialReason.SessionUnavailable</c>. Generous by default — the whole point
    /// of queueing is to survive a lunch break or a long RDP disconnect, not just a few seconds.</summary>
    public int MaxWaitMinutes { get; set; } = 15;
}

/// <summary>Phase 6: request rate-limiting thresholds. See <see cref="RateLimitOptions"/> for the
/// enforcement semantics (any dimension exceeding its limit rejects the request).</summary>
public sealed class RateLimitConfig
{
    public bool Enabled { get; set; } = true;
    public int PerMinutePerClient { get; set; } = 30;
    public int PerMinutePerExecutable { get; set; } = 20;
    public int PerMinutePerSid { get; set; } = 30;
    public int BurstSize { get; set; } = 8;
    public int BurstWindowSeconds { get; set; } = 5;

#if !PEB_INSTALLER
    internal RateLimitOptions ToOptions() => new()
    {
        PerMinutePerClient     = PerMinutePerClient,
        PerMinutePerExecutable = PerMinutePerExecutable,
        PerMinutePerSid        = PerMinutePerSid,
        BurstSize              = BurstSize,
        BurstWindow            = TimeSpan.FromSeconds(BurstWindowSeconds)
    };
#endif
}
