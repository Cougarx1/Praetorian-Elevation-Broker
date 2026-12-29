using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Hal9000.Peb.Authenticode;
using Hal9000.Peb.Contracts;
using Microsoft.Win32;

namespace Hal9000.Peb.Installer;

// Windows Installed Apps is a front end to the existing elevated removal engine.
// Never remove ProgramData, trust certificates, or another version's application tree.
internal static class WindowsAppLifecycle
{
    internal const string RegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PraetorianElevationBroker";
    private const string Executable = "Hal9000.Peb.Installer.exe";

    internal static Dictionary<string, object> RegistrationValues(string target, string version)
    {
        RequireTarget(target, version);
        return new()
        {
            ["DisplayName"] = "Praetorian Elevation Broker", ["Publisher"] = "Praetorian Systems",
            ["DisplayVersion"] = version, ["InstallLocation"] = target,
            ["DisplayIcon"] = '"' + Path.Combine(target, Executable) + "\",0",
            ["UninstallString"] = '"' + Path.Combine(target, Executable) + "\" --uninstall-ui",
            ["NoModify"] = 1, ["NoRepair"] = 1
        };
    }

    internal static void Register(string target, string version)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.CreateSubKey(RegistryPath, writable: true);
        foreach (var (name, value) in RegistrationValues(target, version))
            key.SetValue(name, value, value is int ? RegistryValueKind.DWord : RegistryValueKind.String);
        key.SetValue("InstallDate", DateTime.UtcNow.ToString("yyyyMMdd"), RegistryValueKind.String);
        RequireRegistration(target, version);
    }

    internal static void RequireRegistration(string target, string version)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(RegistryPath);
        foreach (var (name, value) in RegistrationValues(target, version))
            if (!Equals(key?.GetValue(name), value)) throw new InvalidOperationException("Installed Apps registration mismatch: " + name);
    }

    internal static void RequireTarget(string target, string version)
    {
        if (!Version.TryParse(version, out _) || version != Path.GetFileName(version) || version.Contains(':'))
            throw new InvalidOperationException("Invalid installed product version.");
        string expected = Path.Combine(ReleaseImageProvisioner.ProductRoot, version);
        if (!Path.GetFullPath(target).TrimEnd(Path.DirectorySeparatorChar).Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Removal target is not the exact versioned PEB directory.");
    }

    internal static void RequireNoReparse(string path)
    {
        for (string? current = Path.GetFullPath(path); current is not null; current = Path.GetDirectoryName(current))
            if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Refusing a reparse point in the application path.");
    }

    internal static int UninstallInteractive(bool confirmed)
    {
        Mutex? operation = null;
        bool acquired = false;
        string? log = null;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            {
                // The internal handoff is accepted only from an already elevated process.
                if (confirmed) throw new InvalidOperationException("Uninstall requires administrator authorization.");
                Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas", Arguments = "--uninstall-ui" });
                return 0;
            }
            operation = new Mutex(false, @"Global\Praetorian.PEB.Setup");
            try { acquired = operation.WaitOne(TimeSpan.FromSeconds(10)); }
            catch (AbandonedMutexException) { acquired = true; }
            if (!acquired) throw new InvalidOperationException("PEB setup or removal is already running. Wait for it to finish.");
            string version = ReleaseImageProvisioner.GetExecutingProductVersion();
            string target = ReleaseImageProvisioner.GetVersionedInstallDirectory();
            string source = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
            RequireTarget(target, version); RequireNoReparse(target); RequireNoReparse(source);
            ReleaseManifestVerifier.RequireCanonicalRunningInstaller(source, Environment.ProcessPath!);
            AuthenticodeVerifier.Verify(Environment.ProcessPath!);
            ReleaseManifestVerifier.Verify(source, version);
            RequireRegistration(target, version);
            RequireServiceTargets(target);
            if (!confirmed && MessageBox(IntPtr.Zero,
                $"Uninstall Praetorian Elevation Broker v{version}?\n\nPEB services and this version's application files will be removed. Production configuration, approval keys, audit history, shared Praetorian certificates and Microsoft runtimes will be preserved.",
                "Uninstall Praetorian Elevation Broker", 0x124) != 6) return 0; // Yes/No, default No.

            // A running installed executable cannot delete itself. Reuse the signed release
            // from protected diagnostic staging and exit the original process before removal.
            if (!confirmed)
            {
                string parent = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PraetorianPEBSetup");
                RequireNoReparse(parent);
                Directory.CreateDirectory(parent); ReleaseImageProvisioner.ApplyAdministrativeAcl(parent);
                string stage = Path.Combine(parent, "uninstall-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(stage); ReleaseImageProvisioner.ApplyAdministrativeAcl(stage);
                string payload = Path.Combine(stage, "payload");
                Directory.CreateDirectory(payload); ReleaseImageProvisioner.ApplyAdministrativeAcl(payload);
                foreach (string file in SafeReleaseTree.EnumerateFiles(source))
                {
                    string destination = Path.Combine(payload, Path.GetRelativePath(source, file));
                    Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                    File.Copy(file, destination, overwrite: false);
                }
                ReleaseManifestVerifier.Verify(payload, version);
                string child = Path.Combine(payload, Executable);
                AuthenticodeVerifier.Verify(child);
                _ = Process.Start(new ProcessStartInfo(child) { UseShellExecute = false, CreateNoWindow = true, ArgumentList = { "--uninstall-confirmed" } })
                    ?? throw new InvalidOperationException("Unable to start the authenticated removal engine.");
                return 0;
            }
            // Reject direct removal from inside the target, even for elevated callers.
            string stageRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PraetorianPEBSetup") + Path.DirectorySeparatorChar;
            if (!source.StartsWith(stageRoot, StringComparison.OrdinalIgnoreCase) || source.Equals(target, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Removal must run from protected diagnostic staging.");
            log = Path.Combine(Path.GetDirectoryName(source)!, "uninstall.log");
            File.AppendAllText(log, DateTimeOffset.UtcNow.ToString("o") + " Removing services and exact application version " + version + Environment.NewLine);
            // Enumerate and reject reparse points before any service changes.
            string[] files = SafeReleaseTree.EnumerateFiles(target).ToArray();
            string[] directories = Directory.GetDirectories(target, "*", SearchOption.AllDirectories).OrderByDescending(s => s.Length).ToArray();
            new ServiceInstaller().Uninstall(PebProtocol.CoreServiceName, PebProtocol.HelperServiceName);
            foreach (string file in files)
            {
                RequireNoReparse(file);
                for (int retry = 0; ; retry++)
                {
                    try { File.Delete(file); break; }
                    catch (Exception ex) when (retry < 20 && ex is IOException or UnauthorizedAccessException) { Thread.Sleep(250); }
                }
            }
            foreach (string directory in directories) { RequireNoReparse(directory); Directory.Delete(directory, recursive: false); }
            Directory.Delete(target, recursive: false);
            using (var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                machine.DeleteSubKeyTree(RegistryPath, throwOnMissingSubKey: true);
            File.AppendAllText(log, "PASS: services and application version removed. Protected state, trust and diagnostic staging retained." + Environment.NewLine);
            MessageBox(IntPtr.Zero, "PEB was uninstalled. Configuration, approval keys, audit history and shared certificate trust were preserved.\n\nLog: " + log,
                "PEB uninstall complete", 0x40);
            return 0;
        }
        catch (Exception ex)
        {
            string message = "Uninstall did not complete. No automatic rollback is claimed. Preserve the remaining application files and protected state.\nReason: " + ex.GetType().Name;
            if (log is not null)
            {
                try { File.AppendAllText(log, DateTimeOffset.UtcNow.ToString("o") + " FAIL: " + ex.GetType().Name + " HRESULT=" + ex.HResult.ToString("X8") + Environment.NewLine); }
                catch (IOException) { }
                message += "\nLog: " + log;
            }
            MessageBox(IntPtr.Zero, message, "PEB uninstall could not complete", 0x10);
            return 1;
        }
        finally { if (acquired) operation!.ReleaseMutex(); operation?.Dispose(); }
    }

    private static void RequireServiceTargets(string target)
    {
        foreach (string component in new[] { "Core", "Helper" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\HAL9000PEB." + component);
            if (key is not null && !string.Equals(key.GetValue("ImagePath") as string,
                '"' + Path.Combine(target, $"Hal9000.Peb.{component}.exe") + '"', StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Registered service targets a different installation; removal refused.");
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "MessageBoxW")]
    private static extern int MessageBox(IntPtr owner, string text, string caption, uint type);
}
