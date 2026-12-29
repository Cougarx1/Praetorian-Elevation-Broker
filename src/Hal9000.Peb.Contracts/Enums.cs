namespace Hal9000.Peb.Contracts;

/// <summary>Execution runner kinds supported by the broker.</summary>
public enum RunnerKind
{
    PowerShell,          // pwsh.exe (PowerShell 7+)
    WindowsPowerShell,   // powershell.exe (Windows PowerShell 5.1)
    Cmd,                 // cmd.exe
    Native               // a native executable
}

/// <summary>
/// Identity under which an approved command executes.
/// </summary>
public enum TokenMode
{
    /// <summary>Default. The interactive user's linked-elevated admin token (review #1).
    /// Preserves user profile, HKCU, credentials, and network mappings.</summary>
    UserElevated,

    /// <summary>Future / advanced. LocalSystem identity for machine-scoped work.
    /// Not part of the v1 default path; requires explicit configuration.</summary>
    LocalSystem
}

/// <summary>Standard output channel of an executing process.</summary>
public enum OutputStream
{
    Stdout,
    Stderr
}
