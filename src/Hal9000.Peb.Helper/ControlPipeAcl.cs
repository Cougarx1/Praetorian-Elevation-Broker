using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Phase 4 hardening (design §6.1): the private Core&lt;-&gt;Helper control pipe is restricted to
/// the two service SIDs only. This is infrastructure the Helper is allowed to own — it is not
/// client auth, policy, or business logic (review #12), just protecting the Helper's own channel.
/// </summary>
internal static class ControlPipeAcl
{
    /// <summary>
    /// DACL = LocalSystem (the Helper's own service identity) + Core's virtual service account
    /// (<c>NT SERVICE\HAL9000PEB.Core</c>) + whichever account is actually running this process
    /// right now.
    /// <para>
    /// The first two ACEs are resolved by NAME, not by "whoever happens to be running Helper.exe
    /// at ACL-build time" — Core and Helper are two genuinely different security principals in
    /// production (that's the entire point of the split-service design, §6.1), so an ACE that
    /// only covers Helper's own identity would leave Core with no grant on this pipe at all. A
    /// virtual account's SID is a deterministic hash of its name, so this resolves whether or not
    /// the "HAL9000PEB.Core" service has ever actually been installed.
    /// </para>
    /// <para>
    /// The third ACE (current process) exists only so a dev build — where Helper.exe is launched
    /// interactively by the same admin account as Core, and neither virtual account nor
    /// LocalSystem applies — still works without installing anything.
    /// </para>
    /// </summary>
    internal static PipeSecurity Create()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new PipeAccessRule(
            localSystem,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        try
        {
            var coreAccount = new NTAccount("NT SERVICE", PebProtocol.CoreServiceName);
            var coreSid = (SecurityIdentifier)coreAccount.Translate(typeof(SecurityIdentifier));
            security.AddAccessRule(new PipeAccessRule(
                coreSid,
                PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize,
                AccessControlType.Allow));
        }
        catch (IdentityNotMappedException ex)
        {
            // Should not happen — virtual account SIDs are computed, not looked up — but never
            // let a resolution hiccup silently leave Core locked out with no diagnostic.
            Console.Error.WriteLine(
                $"[Helper] Could not resolve NT SERVICE\\{PebProtocol.CoreServiceName}: {ex.Message}");
        }

        // FullControl, not just ReadWrite: creating each *additional* instance of an existing
        // named pipe is itself an access check against the pipe's own DACL — the account that
        // owns the server loop needs PipeAccessRights.CreateNewInstance for every instance after
        // the first, not just the FirstPipeInstance one. In production this is moot (the Helper
        // runs as LocalSystem, already FullControl above); in a dev build where Helper.exe runs
        // interactively as the admin, "self" IS the server loop's identity, so it needs the same
        // rights LocalSystem would have.
        SecurityIdentifier self = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Could not resolve the current process SID for the control pipe DACL.");
        security.AddAccessRule(new PipeAccessRule(
            self,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        return security;
    }
}
