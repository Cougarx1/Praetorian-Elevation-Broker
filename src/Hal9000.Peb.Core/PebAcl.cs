using System.Security.AccessControl;
using System.Security.Principal;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 4 hardening (design §7.11): write-restriction for <c>peb-config.json</c> and the
/// <c>%ProgramData%\HAL9000PEB</c> tree so a medium-integrity process — including an AI client —
/// cannot register or alter itself in the Client Registry, and cannot tamper with executor
/// settings, redaction rules, or logging targets.
/// <para>
/// ACEs are granted to the <em>account SID</em> (never the Administrators <em>group</em> SID):
/// a UAC-filtered admin token carries the Administrators group as deny-only, so an ACE that only
/// names the group would lock the interactive admin's own medium-IL Core process out of a file it
/// just wrote. Naming the account directly still lets that specific principal through while
/// keeping every other medium-IL process (and every other user) out.
/// </para>
/// </summary>
internal static class PebAcl
{
    /// <summary>
    /// Locks a single file (typically <c>peb-config.json</c>) down to: the current process
    /// account (full control — Core must be able to re-seed/update it), BUILTIN\Administrators
    /// and SYSTEM (full control — installer/admin tooling), and Interactive (read-only — so
    /// diagnostics tooling can inspect the file without being able to write it). Best-effort:
    /// failures are logged, never thrown, so a locked-down filesystem never blocks startup.
    /// </summary>
    internal static void ProtectConfigFile(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            if (!fileInfo.Exists) return;

            FileSecurity security = fileInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            SecurityIdentifier? self = WindowsIdentity.GetCurrent().User;
            if (self is not null)
                security.AddAccessRule(new FileSystemAccessRule(
                    self, FileSystemRights.FullControl, AccessControlType.Allow));

            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                admins, FileSystemRights.FullControl, AccessControlType.Allow));

            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                system, FileSystemRights.FullControl, AccessControlType.Allow));

            // Real bug found live on HAL9000 during Phase 6 verification: this ACE originally
            // omitted FileSystemRights.ReadPermissions (READ_CONTROL). File.ReadAllText opens
            // with FileAccess.Read, which the OS maps to GENERIC_READ — and GENERIC_READ's
            // generic mapping for file objects always includes STANDARD_RIGHTS_READ (=
            // READ_CONTROL) alongside FILE_READ_DATA/ATTRIBUTES/EA. CreateFile requires every
            // bit of the requested access mask to be granted by some applicable ACE, so without
            // READ_CONTROL this ACE could never actually satisfy a real read — the "diagnostics
            // tooling can inspect the file" promise in this class's own doc comment was false for
            // every principal relying on the Interactive grant, regardless of which identity
            // seeded the file. This is what actually broke --status's config read twice in a row
            // during live verification, independently of the separate stale-file-ownership issue.
            var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                interactive,
                FileSystemRights.ReadData | FileSystemRights.ReadAttributes |
                FileSystemRights.ReadExtendedAttributes | FileSystemRights.ReadPermissions,
                AccessControlType.Allow));

            fileInfo.SetAccessControl(security);
            Console.WriteLine($"[acl] Write-restricted: {path}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[acl] Could not restrict '{path}': {ex.Message}");
        }
    }

    /// <summary>
    /// Locks a directory (typically <c>%ProgramData%\HAL9000PEB</c>) down the same way, applied
    /// to the directory and inherited by its contents (audit.jsonl, peb-config.json, etc.).
    /// Used by the Phase 4 installer at provisioning time.
    /// </summary>
    internal static void ProtectDirectory(string path)
    {
        try
        {
            var dirInfo = new DirectoryInfo(path);
            if (!dirInfo.Exists) return;

            DirectorySecurity security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            SecurityIdentifier? self = WindowsIdentity.GetCurrent().User;
            if (self is not null)
                security.AddAccessRule(new FileSystemAccessRule(
                    self, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

            // Same READ_CONTROL omission as ProtectConfigFile above, fixed the same way.
            var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                interactive,
                FileSystemRights.ReadData | FileSystemRights.ListDirectory | FileSystemRights.ReadAttributes |
                FileSystemRights.ReadPermissions,
                inherit, PropagationFlags.None, AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
            Console.WriteLine($"[acl] Write-restricted: {path}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[acl] Could not restrict '{path}': {ex.Message}");
        }
    }
}
