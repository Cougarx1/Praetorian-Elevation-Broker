using System.Security.Principal;

#if PEB_INSTALLER
namespace Hal9000.Peb.Installer;
#else
namespace Hal9000.Peb.Core;
#endif

/// <summary>Single fail-closed enforcement boundary for installed-service configuration.</summary>
public static class ProductionConfigValidator
{
    public static void ValidateOrThrow(PebConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        var errors = new List<string>();

        if (!string.Equals(config.Mode, "production", StringComparison.OrdinalIgnoreCase))
            errors.Add("mode must be 'production'");
        if (!config.EnableSecretRedaction)
            errors.Add("secret redaction must be enabled");
        if (!config.EnableEventLog || !config.EnableEtw)
            errors.Add("Event Log and ETW audit sinks must be enabled");
        if (!config.RateLimit.Enabled)
            errors.Add("request rate limiting must be enabled");
        if (config.Defaults.TimeoutSeconds is < 1 or > 3600 || config.Defaults.MaxOutputBytes is < 1024 or > 268435456)
            errors.Add("execution defaults exceed production bounds");
        if (config.ApprovalQueue.PollIntervalSeconds is < 1 or > 60 || config.ApprovalQueue.MaxWaitMinutes is < 1 or > 1440)
            errors.Add("approval queue settings exceed production bounds");
        if (!config.Clients.Any(client => client.Enabled))
            errors.Add("at least one enabled production client is required");

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var client in config.Clients)
        {
            string label = string.IsNullOrWhiteSpace(client.ClientId) ? "(blank client id)" : client.ClientId;
            if (!ids.Add(client.ClientId)) errors.Add($"duplicate client id '{label}'");
            if (client.ExecutablePath == "*" || !Path.IsPathFullyQualified(client.ExecutablePath))
                errors.Add($"client '{label}' must use an exact absolute executable path");
            if (string.Equals(client.SigningCertThumbprint, "DEV", StringComparison.OrdinalIgnoreCase)
                || client.SigningCertThumbprint.Length != 40
                || client.SigningCertThumbprint.Any(c => !Uri.IsHexDigit(c)))
                errors.Add($"client '{label}' must use a 40-hex Authenticode certificate thumbprint");
            if (string.IsNullOrWhiteSpace(client.Publisher))
                errors.Add($"client '{label}' must bind an Authenticode publisher name");
            if (!Version.TryParse(client.MinVersion, out _))
                errors.Add($"client '{label}' has an invalid minimum version");
            if (string.IsNullOrWhiteSpace(client.AllowedUserSid))
                errors.Add($"client '{label}' must bind an allowed user SID");
            else
            {
                try { _ = new SecurityIdentifier(client.AllowedUserSid); }
                catch { errors.Add($"client '{label}' has an invalid allowed user SID"); }
            }
        }

        if (errors.Count != 0)
            throw new InvalidOperationException(
                "PRODUCTION_CONFIG_POLICY_VIOLATION: " + string.Join("; ", errors));
    }
}
