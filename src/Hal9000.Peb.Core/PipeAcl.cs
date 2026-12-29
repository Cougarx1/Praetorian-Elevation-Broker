using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 4 hardening (design §7.2, §6.1): builds the restrictive DACL for the client-facing
/// named pipe. No <c>Everyone</c>, no <c>ANONYMOUS LOGON</c>, no network access — only the
/// interactive user and the PEB service identity may connect.
/// </summary>
internal static class PipeAcl
{
    /// <summary>
    /// DACL = Interactive (well-known SID, i.e. whoever is logged on locally/interactively) +
    /// the identity Core itself runs under. In production Core runs under the virtual service
    /// account <c>NT SERVICE\HAL9000PEB</c> (provisioned by the Phase 4 installer); in a dev
    /// build it is simply the interactive admin, which the current-process SID already covers.
    /// Either way the ACE is derived from <see cref="WindowsIdentity.GetCurrent"/> so it never
    /// needs to hard-code an account name.
    /// </summary>
    internal static PipeSecurity CreateClientPipeSecurity()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        security.AddAccessRule(new PipeAccessRule(
            interactive,
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            AccessControlType.Allow));

        SecurityIdentifier self = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Could not resolve the current process SID for the pipe DACL.");
        security.AddAccessRule(new PipeAccessRule(
            self,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        return security;
    }
}
