using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 6: the restrictive DACL for the admin/diagnostics pipe (<c>hal9000-peb status</c>).
/// Deliberately narrower than <see cref="PipeAcl"/>'s client-facing DACL — AI clients never need
/// (and must never get) access here. Only Local Administrators and the identity Core itself runs
/// under may connect; there is no "Interactive" ACE the way there is for the client pipe, because
/// this pipe exposes no execution capability but does reveal operational detail (session state,
/// queue depth) that should stay admin-only.
/// </summary>
internal static class AdminPipeAcl
{
    internal static PipeSecurity CreateAdminPipeSecurity()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new PipeAccessRule(
            administrators,
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            AccessControlType.Allow));

        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new PipeAccessRule(
            localSystem,
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
            AccessControlType.Allow));

        // Whatever identity Core itself runs under (virtual service account in production, the
        // interactive admin in dev) must also be able to open the pipe it just created.
        SecurityIdentifier self = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Could not resolve the current process SID for the admin pipe DACL.");
        security.AddAccessRule(new PipeAccessRule(
            self,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        return security;
    }
}
