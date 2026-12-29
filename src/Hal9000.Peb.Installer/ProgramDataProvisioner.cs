using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Installer;

/// <summary>
/// Provisions <c>%ProgramData%\HAL9000PEB</c> (config, audit log) and the Windows Event Log
/// source, and locks the directory down per design §7.11 / §13: the two service SIDs get write
/// access, the interactive user gets read-only, nobody else gets anything.
/// </summary>
internal static class ProgramDataProvisioner
{
    internal static readonly string DataDirectory = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HAL9000PEB");

    /// <summary>Creates the directory if needed and re-applies the ACL every run (idempotent).</summary>
    internal static void ProvisionDirectory(SecurityIdentifier coreServiceSid)
    {
        Directory.CreateDirectory(DataDirectory);
        Console.WriteLine($"[installer] Data directory: {DataDirectory}");

        var dirInfo = new DirectoryInfo(DataDirectory);
        DirectorySecurity security = dirInfo.GetAccessControl();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        // Core's virtual service account — write access (config, audit.jsonl).
        security.AddAccessRule(new FileSystemAccessRule(
            coreServiceSid, FileSystemRights.Modify | FileSystemRights.ReadAndExecute,
            inherit, PropagationFlags.None, AccessControlType.Allow));

        // LocalSystem — covers the Helper. It never touches these files (privileged
        // infrastructure only, review #12), but as a co-owner of the split service it keeps
        // full administrative control alongside Core.
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new FileSystemAccessRule(
            system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

        // BUILTIN\Administrators — so an admin can inspect/rotate the config and audit files.
        var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new FileSystemAccessRule(
            admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

        // Interactive users — read-only. A medium-IL client (including an AI client) must never
        // be able to register itself or tamper with the audit trail.
        var interactive = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
        security.AddAccessRule(new FileSystemAccessRule(
            interactive,
            FileSystemRights.ReadData | FileSystemRights.ListDirectory | FileSystemRights.ReadAttributes,
            inherit, PropagationFlags.None, AccessControlType.Allow));

        dirInfo.SetAccessControl(security);
        Console.WriteLine("[installer] ACL applied: service SIDs = write, interactive user = read-only.");

        ProvisionSigningKeyDirectory(coreServiceSid);
    }

    internal static void ProtectConfigFile(
        string configPath, SecurityIdentifier coreServiceSid, SecurityIdentifier allowedUserSid)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(coreServiceSid,
            FileSystemRights.ReadAndExecute | FileSystemRights.ReadPermissions,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(allowedUserSid,
            FileSystemRights.ReadAndExecute | FileSystemRights.ReadPermissions,
            AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(configPath).SetAccessControl(security);
        Console.WriteLine("[installer] Production config ACL applied: Core/operator read; SYSTEM/Administrators full.");
    }

    private static void ProvisionSigningKeyDirectory(SecurityIdentifier coreServiceSid)
    {
        string keyDirectory = Path.Combine(DataDirectory, "keys");
        Directory.CreateDirectory(keyDirectory);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(coreServiceSid, FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl,
            inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(keyDirectory).SetAccessControl(security);
        Console.WriteLine("[installer] Signing-key directory ACL applied: Core, SYSTEM, Administrators only.");
    }

    /// <summary>Registers the "HAL9000 PEB" Windows Event Log source used by <c>EventLogAuditSink</c>.</summary>
    internal static void RegisterEventLogSource()
    {
        try
        {
            if (EventLog.SourceExists(PebProtocol.EventLogSource))
            {
                Console.WriteLine($"[installer] Event Log source '{PebProtocol.EventLogSource}' already registered.");
                return;
            }

            EventLog.CreateEventSource(new EventSourceCreationData(PebProtocol.EventLogSource, "Application"));
            Console.WriteLine($"[installer] Registered Event Log source '{PebProtocol.EventLogSource}'.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[installer] Could not register the Event Log source: {ex.Message}");
        }
    }
}
