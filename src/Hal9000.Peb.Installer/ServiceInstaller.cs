using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;

namespace Hal9000.Peb.Installer;

/// <summary>Bounded SCM transitions. Each observation closes its handle so deletion can finish.</summary>
internal sealed class ServiceInstaller
{
    internal sealed record Registration(string Name, string DisplayName, string BinaryPath, string Account);
    internal sealed record Snapshot(string BinaryPath, string Account, uint StartType, ServiceControllerStatus Status);
    private readonly Func<string[], int> _runSc;
    private readonly Func<string, Snapshot?> _read;
    private readonly Action<TimeSpan> _delay;
    private readonly Func<long> _ticks;
    private readonly int _timeoutMs;

    internal ServiceInstaller(Func<string[], int>? runSc = null, Func<string, Snapshot?>? read = null,
        Action<TimeSpan>? delay = null, Func<long>? ticks = null, int timeoutMs = 30_000)
    {
        _runSc = runSc ?? RunSc;
        _read = read ?? ReadSnapshot;
        _delay = delay ?? Thread.Sleep;
        _ticks = ticks ?? (() => Environment.TickCount64);
        _timeoutMs = timeoutMs;
    }

    internal static string FormatBinaryPath(string exePath, string? arguments = null) =>
        string.IsNullOrEmpty(arguments) ? $"\"{exePath}\"" : $"\"{exePath}\" {arguments}";

    // Caller supplies Core then Helper. Inspect both before the first stop.
    internal void RegisterServices(params Registration[] services)
        => RegisterServicesPreservingSecurity(false, services);

    internal void RegisterServicesPreservingSecurity(bool authenticatedUpgrade, params Registration[] services)
    {
        Snapshot?[] before = services.Select(service => _read(service.Name)).ToArray();
        if (authenticatedUpgrade && before.Where((state, i) => state is null || state.StartType != 2 ||
                !state.Account.Equals(services[i].Account, StringComparison.OrdinalIgnoreCase)).Any())
            throw new InvalidOperationException("Authenticated upgrade must preserve the existing service identities.");
        for (int i = 0; i < services.Length; i++) Stop(services[i].Name, before[i]);
        var replace = new bool[services.Length];
        for (int i = 0; i < services.Length; i++)
        {
            Snapshot? current = _read(services[i].Name);
            if (authenticatedUpgrade)
            {
                if (current is null) throw new InvalidOperationException("Service disappeared during authenticated upgrade.");
                // Change only the executable path. Deleting/recreating would discard the existing service DACL.
                if (!Matches(current, services[i])) RequireSc("config", services[i].Name, "binPath=", services[i].BinaryPath);
                continue;
            }
            replace[i] = current is null || !Matches(current, services[i]);
            if (replace[i] && current is not null)
            {
                // Status 0 denotes SCM's ERROR_SERVICE_MARKED_FOR_DELETE observation.
                if (current.Status != 0) RequireSc("delete", services[i].Name);
                Wait(services[i].Name, state => state is null, "deletion/name availability");
            }
        }
        for (int i = 0; i < services.Length; i++)
        {
            Registration service = services[i];
            if (replace[i])
                RequireSc("create", service.Name, "binPath=", service.BinaryPath,
                    "obj=", service.Account, "start=", "auto", "DisplayName=", service.DisplayName);
            Snapshot? registered = _read(service.Name);
            if (registered is null || !Matches(registered, service) || registered.Status != ServiceControllerStatus.Stopped)
                throw new InvalidOperationException($"Service '{service.Name}' registration verification failed: {Describe(registered)}");
            RequireSc("failure", service.Name, "reset=", "86400",
                "actions=", "restart/60000/restart/60000/restart/60000");
        }
    }

    // Start only after configuration and ACL setup. The supported order is Helper then Core.
    internal void StartServices(params string[] names)
    {
        foreach (string name in names)
        {
            RequireSc("start", name);
            Wait(name, state => state?.Status == ServiceControllerStatus.Running, "Running");
        }
        foreach (string name in names)
            if (_read(name)?.Status != ServiceControllerStatus.Running)
                throw new InvalidOperationException($"Service '{name}' did not remain Running.");
    }

    internal void Uninstall(params string[] names)
    {
        Snapshot?[] before = names.Select(_read).ToArray();
        for (int i = 0; i < names.Length; i++) Stop(names[i], before[i]);
        foreach (string name in names)
        {
            Snapshot? state = _read(name);
            if (state is null) continue;
            if (state.Status != 0) RequireSc("delete", name);
            Wait(name, current => current is null, "deletion/name availability");
        }
    }

    internal void ReportState(params string[] names)
    {
        foreach (string name in names)
        {
            try { Console.Error.WriteLine($"[installer] Actual state '{name}': {Describe(_read(name))}"); }
            catch (Exception ex) { Console.Error.WriteLine($"[installer] Cannot query '{name}': {ex.Message}"); }
        }
    }

    private void Stop(string name, Snapshot? state)
    {
        if (state is null || state.Status == ServiceControllerStatus.Stopped) return;
        if (state.Status == 0)
        {
            Wait(name, current => current is null, "deletion/name availability");
            return;
        }
        if (state.Status == ServiceControllerStatus.StartPending)
            state = Wait(name, current => current?.Status != ServiceControllerStatus.StartPending, "start transition before stop");
        if (state is null || state.Status == ServiceControllerStatus.Stopped) return;
        if (state.Status != ServiceControllerStatus.StopPending) RequireSc("stop", name);
        Wait(name, current => current is null || current.Status == ServiceControllerStatus.Stopped, "Stopped");
    }

    private Snapshot? Wait(string name, Func<Snapshot?, bool> reached, string expected)
    {
        long started = _ticks();
        Snapshot? state;
        do
        {
            state = _read(name);
            if (reached(state)) return state;
            if (_ticks() - started >= _timeoutMs) break;
            _delay(TimeSpan.FromMilliseconds(200));
        } while (true);
        throw new System.TimeoutException($"Service '{name}' did not reach {expected} within {_timeoutMs}ms; actual {Describe(state)}.");
    }

    private void RequireSc(params string[] args)
    {
        int exit = _runSc(args);
        if (exit != 0) throw new InvalidOperationException($"sc.exe {string.Join(' ', args)} failed with exit {exit}.");
    }

    private static bool Matches(Snapshot state, Registration service) =>
        string.Equals(state.BinaryPath, service.BinaryPath, StringComparison.Ordinal) &&
        string.Equals(state.Account, service.Account, StringComparison.OrdinalIgnoreCase) && state.StartType == 2;

    private static string Describe(Snapshot? state) => state is null ? "absent" :
        $"status={state.Status}, binPath={state.BinaryPath}, account={state.Account}, startType={state.StartType}";

    internal static Snapshot? ReadSnapshot(string name)
    {
        try
        {
            using var controller = new ServiceController(name);
            ServiceControllerStatus status = controller.Status;
            // ServiceHandle opens a separate caller-owned handle; controller.Dispose does not close it.
            using SafeHandle handle = controller.ServiceHandle;
            _ = QueryServiceConfig(handle, IntPtr.Zero, 0, out uint bytes);
            int error = Marshal.GetLastWin32Error();
            if (error != 122) throw new Win32Exception(error, $"QueryServiceConfig '{name}' failed");
            IntPtr buffer = Marshal.AllocHGlobal(checked((int)bytes));
            try
            {
                if (!QueryServiceConfig(handle, buffer, bytes, out _)) throw new Win32Exception(Marshal.GetLastWin32Error());
                ServiceConfig config = Marshal.PtrToStructure<ServiceConfig>(buffer);
                return new Snapshot(Marshal.PtrToStringUni(config.BinaryPath)!,
                    Marshal.PtrToStringUni(config.Account)!, config.StartType, status);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        catch (Exception ex) when (ex is Win32Exception || ex.InnerException is Win32Exception)
        {
            var error = (ex as Win32Exception ?? (Win32Exception)ex.InnerException!).NativeErrorCode;
            if (error == 1060) return null;
            if (error == 1072) return new Snapshot("", "", 0, 0);
            throw;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        internal uint ServiceType, StartType, ErrorControl;
        internal IntPtr BinaryPath, LoadOrderGroup;
        internal uint TagId;
        internal IntPtr Dependencies, Account, DisplayName;
    }

    [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(SafeHandle service, IntPtr config, uint size, out uint needed);

    private static int RunSc(string[] args)
    {
        var psi = new ProcessStartInfo("sc.exe")
        {
            UseShellExecute = false, RedirectStandardOutput = true,
            RedirectStandardError = true, CreateNoWindow = true
        };
        foreach (string arg in args) psi.ArgumentList.Add(arg);
        Console.WriteLine($"[installer] sc.exe {string.Join(' ', args)}");
        using Process process = Process.Start(psi) ?? throw new InvalidOperationException("Cannot start sc.exe.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (!string.IsNullOrWhiteSpace(stdout)) Console.WriteLine(stdout.TrimEnd());
        if (!string.IsNullOrWhiteSpace(stderr)) Console.Error.WriteLine(stderr.TrimEnd());
        return process.ExitCode;
    }
}
