using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

namespace Hal9000.Peb.Installer;

internal static class ReleaseImageProvisioner
{
    internal static readonly string ProductRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB");

    internal static string GetVersionedInstallDirectory()
    {
        return Path.Combine(ProductRoot, GetExecutingProductVersion());
    }

    internal static string GetExecutingProductVersion()
    {
        string version = FileVersionInfo.GetVersionInfo(Environment.ProcessPath!).ProductVersion
            ?.Split('+', 2)[0]
            ?? throw new InvalidOperationException("Installer has no product version.");
        if (!Version.TryParse(version, out _))
            throw new InvalidOperationException($"Installer product version '{version}' is invalid.");
        return version;
    }

    internal static string Provision(string sourceDirectory, SecurityIdentifier allowedUserSid)
    {
        string source = Path.GetFullPath(sourceDirectory);
        string target = GetVersionedInstallDirectory();
        if (string.Equals(source.TrimEnd(Path.DirectorySeparatorChar),
                target.TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase))
        {
            ApplyAcl(target, allowedUserSid, coreServiceSid: null);
            return target;
        }

        if (Directory.Exists(target))
            throw new InvalidOperationException(
                $"Versioned production directory already exists: '{target}'. Refusing to overwrite it.");

        Directory.CreateDirectory(ProductRoot);
        ApplyAdministrativeAcl(ProductRoot);

        string staging = target + ".staging-" + Guid.NewGuid().ToString("N");
        Directory.CreateDirectory(staging);
        ApplyAdministrativeAcl(staging);

        try
        {
            foreach (string sourceFile in SafeReleaseTree.EnumerateFiles(source))
            {
                string relative = Path.GetRelativePath(source, sourceFile);
                if (relative.EndsWith(".pdb", StringComparison.OrdinalIgnoreCase) ||
                    relative.Equals("uninstall.ps1", StringComparison.OrdinalIgnoreCase))
                    continue;

                string destination = Path.Combine(staging, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(sourceFile, destination, overwrite: false);
                if (!CryptographicOperations.FixedTimeEquals(
                        SHA256.HashData(File.ReadAllBytes(sourceFile)),
                        SHA256.HashData(File.ReadAllBytes(destination))))
                    throw new InvalidOperationException($"Copy verification failed for '{relative}'.");
            }

            Directory.Move(staging, target);
            ApplyAcl(target, allowedUserSid, coreServiceSid: null);
            Console.WriteLine($"[installer] Protected release image: {target}");
            return target;
        }
        catch
        {
            if (Directory.Exists(staging)) Directory.Delete(staging, recursive: true);
            throw;
        }
    }

    internal static void GrantCoreServiceReadExecute(
        string installDirectory, SecurityIdentifier allowedUserSid, SecurityIdentifier coreServiceSid)
        => ApplyAcl(installDirectory, allowedUserSid, coreServiceSid);

    internal static void ApplyAdministrativeAcl(string directory)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        AddDirectoryRule(security,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
        AddDirectoryRule(security,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
        new DirectoryInfo(directory).SetAccessControl(security);
    }

    private static void ApplyAcl(
        string directory, SecurityIdentifier allowedUserSid, SecurityIdentifier? coreServiceSid)
    {
        ApplyAdministrativeAcl(directory);
        DirectorySecurity security = new DirectoryInfo(directory).GetAccessControl();
        AddDirectoryRule(security, allowedUserSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
        if (coreServiceSid is not null)
            AddDirectoryRule(security, coreServiceSid, FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize);
        new DirectoryInfo(directory).SetAccessControl(security);
    }

    private static void AddDirectoryRule(
        DirectorySecurity security, SecurityIdentifier sid, FileSystemRights rights)
        => security.AddAccessRule(new FileSystemAccessRule(
            sid, rights,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
}
