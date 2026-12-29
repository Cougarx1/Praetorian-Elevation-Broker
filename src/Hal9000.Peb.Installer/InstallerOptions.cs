using System.Security.Principal;

namespace Hal9000.Peb.Installer;

internal sealed record InstallerOptions(bool Uninstall, SecurityIdentifier? AllowedUserSid)
{
    internal static InstallerOptions Parse(string[] args)
    {
        bool uninstall = false;
        string? allowedUserSid = null;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--uninstall":
                    uninstall = true;
                    break;
                case "--production":
                case "--require-signed":
                    break;
                case "--allowed-user-sid" when i + 1 < args.Length:
                    allowedUserSid = args[++i];
                    break;
                default:
                    throw new ArgumentException($"Unsupported installer argument: {args[i]}");
            }
        }

        if (uninstall) return new InstallerOptions(true, null);
        if (string.IsNullOrWhiteSpace(allowedUserSid))
            throw new ArgumentException("Production installation requires --allowed-user-sid <SID>.");

        return new InstallerOptions(false, new SecurityIdentifier(allowedUserSid));
    }
}
