using Hal9000.Peb.Authenticode;
using System.Text.RegularExpressions;

namespace Praetorian.Peb.Setup;

// Only messages authored by setup are safe to persist. Arbitrary exception messages
// and child output may contain configuration values or user-supplied input.
internal static class SetupFailure
{
    private static readonly object SafeReason = new();

    internal static InvalidOperationException Refuse(string reason)
    {
        var error = new InvalidOperationException(reason);
        error.Data[SafeReason] = true;
        return error;
    }

    internal static string Describe(string stage, Exception error)
    {
        return $"FAIL [{stage}]: {Reason(error)} ({error.GetType().Name}; HRESULT 0x{error.HResult:X8})";
    }

    internal static string ForUser(string stage, Exception error)
    {
        string summary = stage switch
        {
            "private certificate trust" or "independent trust authentication" or "existing installation and trust inspection" or "authenticated payload verification" => "Certificate or release verification could not complete.",
            "Microsoft runtime installation" => "The required Microsoft components could not be installed.",
            "PEB production installation" => "PEB could not finish installing its services.",
            "installed-state verification" => "PEB did not pass the required startup and installation checks.",
            "existing installation inspection" => "The existing PEB installation did not pass its checks.",
            "operator resolution" => "The intended Windows operator could not be confirmed.",
            _ => "Setup could not continue."
        };
        if (error is Hal9000.Peb.Installer.OperatorMismatchException)
            summary = "The selected Windows operator does not match this installation.";
        string detail = error switch
        {
            Hal9000.Peb.Installer.ClientMigrationRequiredException migration => "\nConfigured client: " + migration.ClientId,
            Hal9000.Peb.Installer.OperatorMismatchException mismatch => "\nThis installation is registered to SID " + mismatch.RegisteredSid + ".",
            _ => ""
        };
        return summary + "\n" + Reason(error) + detail;
    }

    private static string Reason(Exception error) => error.Data.Contains(SafeReason) ? error.Message : error switch
        {
            Hal9000.Peb.Installer.ClientMigrationRequiredException => Hal9000.Peb.Installer.ClientMigrationRequiredException.SafeReason,
            Hal9000.Peb.Installer.OperatorMismatchException => Hal9000.Peb.Installer.OperatorMismatchException.SafeReason,
            AuthenticodeVerificationException trust => $"Authenticode verification failed (trust status 0x{trust.TrustStatus:X8}).",
            UnauthorizedAccessException => "Windows denied access. Check permissions without weakening protected-state ACLs.",
            System.Security.Principal.IdentityNotMappedException => "The selected Windows account could not be resolved.",
            IOException => "A filesystem operation failed. Check the installation path, available space and access permissions.",
            System.Text.Json.JsonException => "Configuration or bundle metadata could not be parsed.",
            _ => "The operation failed. Contact the administrator with this stage and error code."
        };

    internal static string ChildResult(string executable, int exitCode, string output)
    {
        string result = $"{executable} exit={exitCode}";
        if (executable == "Hal9000.Peb.Installer.exe")
        {
            foreach (string line in output.Split('\n').Select(line => line.TrimEnd('\r')))
            {
                // Reconstruct lifecycle diagnostics from bounded tokens. Never copy
                // command arguments, service paths/accounts or exception suffixes.
                var action = Regex.Match(line, @"^\[installer\] sc\.exe (stop|delete|create|config|failure|start) (HAL9000PEB\.(?:Core|Helper))(?: |$)");
                if (action.Success) result += $"\nPEB service action: {action.Groups[1].Value} {action.Groups[2].Value}";
                var state = Regex.Match(line, @"^\[installer\] Actual state '(HAL9000PEB\.(?:Core|Helper))': (absent$|status=(?:Stopped|StartPending|StopPending|Running|ContinuePending|PausePending|Paused|0)(?:,|$))");
                if (state.Success) result += $"\nPEB actual state: {state.Groups[1].Value} {state.Groups[2].Value.TrimEnd(',')}";
                var timeout = Regex.Match(line, @"^\[installer\] Installation failed: Service '(HAL9000PEB\.(?:Core|Helper))' did not reach (Stopped|Running|deletion/name availability|start transition before stop) within ([0-9]{1,8})ms; actual (absent\.$|status=(?:Stopped|StartPending|StopPending|Running|ContinuePending|PausePending|Paused|0)(?:,|$))");
                if (timeout.Success) result += $"\nPEB service timeout: {timeout.Groups[1].Value}; expected {timeout.Groups[2].Value}; {timeout.Groups[3].Value}ms; actual {timeout.Groups[4].Value.TrimEnd(',', '.')}";
                string backupPrefix = "[installer] Protected prior config: " + Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HAL9000PEB", "peb-config.json.preupgrade-");
                if (line.StartsWith(backupPrefix, StringComparison.Ordinal) &&
                    Regex.IsMatch(line[backupPrefix.Length..], @"\A[0-9a-f]{32}\.json\z"))
                    result += "\n" + line;
            }
            // The signed engine reports these fixed categories; never retain their
            // arbitrary exception suffixes or configuration/input text.
            string[] categories = ["Configuration preflight failed", "Protected release-image provisioning failed",
                "Copied release image did not pass production preflight", "Authenticated release binding failed",
                "Release verification failed", "Installation failed"];
            foreach (string category in categories)
                if (exitCode != 0 && output.Split('\n').Any(line => line.StartsWith("[installer] " + category, StringComparison.Ordinal)))
                    return result + "\nPEB failure category: " + category;
        }
        return result;
    }
}
