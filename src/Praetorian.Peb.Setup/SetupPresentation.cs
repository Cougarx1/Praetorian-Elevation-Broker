namespace Praetorian.Peb.Setup;

// Presentation only. InstallAsync independently reruns preflight and authorizations.
internal static class SetupPresentation
{
    internal const string AuthenticationFailure = "Certificate authentication did not complete. Installation is blocked.";
    internal const string PrivateTrustFailure = "Required Praetorian certificate trust could not be established or verified. Installation is blocked.";
    internal const string PrivateTrustFailureGuidance = "Setup cannot continue with the required private trust. Resolve the reported failure before retrying. Any previously authorized certificate changes may remain; no automatic rollback is claimed.";
    internal static string InstallAction(PreflightResult? result) => result?.AlreadyInstalled == true ? "Installed" :
        result?.ExistingOperator is null ? "Install PEB" : "Upgrade PEB";

    internal static string Preflight(PreflightResult result, OperatorAccount account) => result.AlreadyInstalled
        ? $"Praetorian Elevation Broker v{result.InstalledVersion} is already installed.\n{result.ServiceSummary}\nInstalled release and diagnostics verified. No overwrite is offered. Select Close; use Windows Installed Apps to uninstall."
        : (result.ExistingOperator is null ? "Checks complete for a fresh installation" : $"Checks complete for upgrade from v{result.InstalledVersion}") +
        "\nOperator: " + account.Name +
        "\nMicrosoft .NET: " + (result.NeedsRuntime ? "will be installed with PEB" : "required runtimes are present") +
        "\nPraetorian certificate trust: " + (result.NeedsTrust ? "official HTTPS reference verified; authorization required" : "public CA certificates are already present") +
        "\nReview the confirmations below. No installation success is claimed by this check.";

    internal static string NextStep(PreflightResult? result, bool resolved, bool hash, bool op, bool trust)
    {
        if (!hash) return "First: confirm that you independently verified this setup's SHA-256 before opening it.";
        if (result is null) return "Next: select Check installation once. It checks files, trust, runtime and existing services; it does not install them.";
        if (result.AlreadyInstalled) return "This version is already installed. Select Close. No overwrite is offered.";
        if (!resolved) return "Next: select Verify operator for the changed account. Other completed checks and approvals are retained.";
        if (!op) return "Next: review the resolved operator and SID, then select Use this account as the PEB operator.";
        if (result.NeedsTrust && (!trust || !result.TrustReferenceVerified)) return "Next: review the authenticated certificate identities and authorize machine-wide trust.";
        return "All required confirmations are complete. Select the installation action to continue.";
    }

    internal static bool CanInstall(PreflightResult? result, bool resolved, bool hash, bool op, bool trust) =>
        result is not null && !result.AlreadyInstalled && resolved && hash && op &&
        (!result.NeedsTrust || (trust && result.TrustReferenceVerified));

    internal static string TrustStatus(PreflightResult result) => result.NeedsTrust
        ? result.TrustReferenceVerified
            ? "Praetorian Systems certificate trust must be established before installation. Setup has authenticated the required public certificates."
            : "Certificate authentication did not complete. Installation is blocked."
        : "Certificate verification complete. Praetorian Systems certificates are already trusted on this computer. No action is required.";

    internal static string TrustAuthorization(PreflightResult? result) => result is null
        ? "Select Check installation to determine whether certificate installation is needed."
        : !result.NeedsTrust ? "No authorization required. No certificate-store modifications are necessary."
        : !result.TrustReferenceVerified ? "No certificate installation is authorized."
        : "Authorize installation into the displayed Windows certificate stores. Trusting the private Root CA extends beyond PEB to certificates issued by this hierarchy. Only public CA certificates are installed. Trust changes may remain if a later step fails. Respect Windows warnings and enterprise restrictions.";

    internal static string RuntimeStatus(PreflightResult? result) => result is null
        ? "Select Check installation to check the required components."
        : result.NeedsRuntime ? "Microsoft .NET 10 Desktop Runtime will be installed automatically."
        : "All required components are installed. No action required.";

    // Called only after the engine's installed-state checks have all succeeded.
    internal static string Completed(OperatorAccount account) =>
        "PEB " + SetupPolicy.Version + " installed and verified." +
        "\nConfigured operator: " + account.Name +
        "\nCore service: Running\nHelper service: Running" +
        "\nRestart: not requested by this installation." +
        "\n\nSign in as the configured operator. Use the installed signed bridge to request a harmless identity check, review its request and explicitly approve or deny it." +
        "\nNo privileged test request was submitted by setup." +
        "\n\nInstallation and first-request guidance:\nhttps://github.com/Cougarx1/PEB/blob/main/DEPLOYMENT.md";
}
