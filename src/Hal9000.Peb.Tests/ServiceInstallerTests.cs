using System.ServiceProcess;
using System.Security.Principal;
using Hal9000.Peb.Installer;
using Xunit;
using Registration = Hal9000.Peb.Installer.ServiceInstaller.Registration;
using Snapshot = Hal9000.Peb.Installer.ServiceInstaller.Snapshot;

namespace Hal9000.Peb.Tests;

public sealed class ServiceInstallerTests
{
    [SkippableFact]
    public void NativeScm_ReplacementClosesObservationHandlesBeforeDeletion()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        Skip.IfNot(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
            "Native SCM regression requires an elevated test process.");
        string name = "PEB.Installer.Test." + Guid.NewGuid().ToString("N");
        // A uniquely named, never-started registration exercises actual SCM handle ownership.
        string exe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var old = new Registration(name, name, ServiceInstaller.FormatBinaryPath(exe, "/c exit 0"), "LocalSystem");
        var replacement = old with { BinaryPath = ServiceInstaller.FormatBinaryPath(exe, "/c exit 1") };
        var installer = new ServiceInstaller(timeoutMs: 5_000);
        try
        {
            installer.RegisterServices(old);
            installer.RegisterServices(replacement);
            installer.RegisterServices(replacement);
            installer.Uninstall(name);
            using var removed = new ServiceController(name);
            Assert.Throws<InvalidOperationException>(() => _ = removed.Status);
        }
        finally { installer.Uninstall(name); }
    }

    private static readonly Registration Core = new("HAL9000PEB.Core", "PEB Core",
        "\"C:\\Program Files\\HAL9000PEB\\1.1.5\\Hal9000.Peb.Core.exe\"", @"NT SERVICE\HAL9000PEB.Core");
    private static readonly Registration Helper = new("HAL9000PEB.Helper", "PEB Helper",
        "\"C:\\Program Files\\HAL9000PEB\\1.1.5\\Hal9000.Peb.Helper.exe\"", "LocalSystem");

    [Theory]
    [InlineData(@"C:\PEB\Service.exe", null)]
    [InlineData(@"C:\Program Files\PEB\Service.exe", "")]
    [InlineData(@"C:\Program Files\PEB\Service.exe", "--service")]
    [InlineData(@"C:\Program Files\PEB\Service.exe", "--config \"C:\\Configuration Files\\peb.json\"")]
    public void BinaryPath_QuotesOnlyExecutableAndPreservesArguments(string exe, string? arguments)
        => Assert.Equal('"' + exe + '"' + (string.IsNullOrEmpty(arguments) ? "" : " " + arguments),
            ServiceInstaller.FormatBinaryPath(exe, arguments));

    [Fact]
    public void FreshInstall_VerifiesBothRegistrationsAndStartsHelperFirst()
    {
        var scm = new FakeScm();
        var installer = scm.Installer();
        installer.RegisterServices(Core, Helper);
        installer.StartServices(Helper.Name, Core.Name);
        Assert.Equal(new[] { "create:HAL9000PEB.Core", "failure:HAL9000PEB.Core",
            "create:HAL9000PEB.Helper", "failure:HAL9000PEB.Helper",
            "start:HAL9000PEB.Helper", "start:HAL9000PEB.Core" }, scm.Commands);
        Assert.Equal(Core.BinaryPath, scm.States[Core.Name].BinaryPath);
        Assert.Equal(Core.Account, scm.States[Core.Name].Account);
        Assert.Equal(Helper.Account, scm.States[Helper.Name].Account);
        Assert.All(scm.States.Values, state => Assert.Equal(2u, state.StartType));
    }

    [Fact]
    public void Upgrade_WaitsForSlowStopsAndDeletionBeforeReplacement()
    {
        var scm = new FakeScm();
        scm.Seed(Core, oldVersion: true);
        scm.Seed(Helper, oldVersion: true);
        scm.Installer().RegisterServices(Core, Helper);
        Assert.Equal(new[] { "stop:HAL9000PEB.Core", "stop:HAL9000PEB.Helper",
            "delete:HAL9000PEB.Core", "delete:HAL9000PEB.Helper",
            "create:HAL9000PEB.Core", "failure:HAL9000PEB.Core",
            "create:HAL9000PEB.Helper", "failure:HAL9000PEB.Helper" }, scm.Commands);
        Assert.True(scm.DelayCount >= 4);
    }

    [Fact]
    public void Repair_StopsButRetainsMatchingRegistrations()
    {
        var scm = new FakeScm();
        scm.Seed(Core); scm.Seed(Helper);
        scm.Installer().RegisterServices(Core, Helper);
        Assert.Equal(new[] { "stop:HAL9000PEB.Core", "stop:HAL9000PEB.Helper",
            "failure:HAL9000PEB.Core", "failure:HAL9000PEB.Helper" }, scm.Commands);
    }

    [Fact]
    public void AuthenticatedUpgrade_ChangesOnlyPathsWithoutDeletingServiceSecurity()
    {
        var scm = new FakeScm(); scm.Seed(Core, true); scm.Seed(Helper, true);
        scm.Installer().RegisterServicesPreservingSecurity(true, Core, Helper);
        Assert.Equal(new[] { "stop:HAL9000PEB.Core", "stop:HAL9000PEB.Helper", "config:HAL9000PEB.Core", "config:HAL9000PEB.Helper",
            "failure:HAL9000PEB.Core", "failure:HAL9000PEB.Helper" }, scm.Commands);
        Assert.Equal(Core.BinaryPath, scm.States[Core.Name].BinaryPath); Assert.Equal(Core.Account, scm.States[Core.Name].Account);
    }

    [Fact]
    public void AuthenticatedUpgrade_RefusesMissingServiceBeforeAnyStop()
    {
        var scm = new FakeScm(); scm.Seed(Core, true);
        Assert.Throws<InvalidOperationException>(() => scm.Installer().RegisterServicesPreservingSecurity(true, Core, Helper));
        Assert.Empty(scm.Commands);
    }

    [Theory]
    [InlineData("stop", "Core")]
    [InlineData("delete", "Core")]
    [InlineData("create", "Helper")]
    [InlineData("failure", "Helper")]
    public void CommandFailure_IsExplicitAndDoesNotStartPartialInstallation(string verb, string component)
    {
        var scm = new FakeScm { FailCommand = verb + ":HAL9000PEB." + component };
        scm.Seed(Core, true); scm.Seed(Helper, true);
        var error = Assert.Throws<InvalidOperationException>(() => scm.Installer().RegisterServices(Core, Helper));
        Assert.Contains("exit 5", error.Message);
        Assert.DoesNotContain(scm.Commands, command => command.StartsWith("start:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void StopOrDeletionTimeout_IsBoundedAndNeverCreatesReplacement(bool deletion)
    {
        var scm = new FakeScm { NeverFinish = deletion ? "delete" : "stop" };
        scm.Seed(Core, true);
        var error = Assert.Throws<System.TimeoutException>(() => scm.Installer().RegisterServices(Core, Helper));
        Assert.Contains(deletion ? "deletion/name availability" : "Stopped", error.Message);
        Assert.Contains(Core.Name, error.Message);
        Assert.Equal(deletion ? 7 : 5, scm.DelayCount);
        Assert.DoesNotContain(scm.Commands, command => command.StartsWith("create:", StringComparison.Ordinal));
    }

    [Fact]
    public void WrongPersistedRegistration_IsRejectedBeforeRecoveryOrStartup()
    {
        var scm = new FakeScm { CorruptCreate = true };
        Assert.Throws<InvalidOperationException>(() => scm.Installer().RegisterServices(Core, Helper));
        Assert.Equal(new[] { "create:HAL9000PEB.Core" }, scm.Commands);
    }

    private sealed class FakeScm
    {
        internal readonly Dictionary<string, Snapshot> States = [];
        internal readonly List<string> Commands = [];
        private readonly Dictionary<string, (string Action, int Reads)> _pending = [];
        internal string? FailCommand, NeverFinish;
        internal bool CorruptCreate;
        internal int DelayCount;
        private long _ticks;
        internal ServiceInstaller Installer() => new(Run, Read,
            delay => { DelayCount++; _ticks += (long)delay.TotalMilliseconds; }, () => _ticks, 1000);
        internal void Seed(Registration service, bool oldVersion = false) => States[service.Name] =
            new Snapshot(oldVersion ? service.BinaryPath.Replace("1.1.5", "1.1.4", StringComparison.Ordinal) : service.BinaryPath,
                service.Account, 2, ServiceControllerStatus.Running);
        private Snapshot? Read(string name)
        {
            if (_pending.TryGetValue(name, out var pending) && pending.Action != NeverFinish)
            {
                if (pending.Reads > 0) _pending[name] = (pending.Action, pending.Reads - 1);
                else
                {
                    _pending.Remove(name);
                    if (pending.Action == "delete") States.Remove(name);
                    else States[name] = States[name] with { Status = ServiceControllerStatus.Stopped };
                }
            }
            return States.GetValueOrDefault(name);
        }
        private int Run(string[] args)
        {
            string command = args[0] + ":" + args[1];
            Commands.Add(command);
            if (command == FailCommand) return 5;
            string name = args[1];
            switch (args[0])
            {
                case "config":
                    Assert.Equal(4, args.Length); Assert.Equal("binPath=", args[2]);
                    States[name] = States[name] with { BinaryPath = args[3] }; break;
                case "stop":
                    // Proves Helper is not stopped before Core's stop transition completes.
                    if (name == Helper.Name && States.TryGetValue(Core.Name, out var core))
                        Assert.Equal(ServiceControllerStatus.Stopped, core.Status);
                    States[name] = States[name] with { Status = ServiceControllerStatus.StopPending };
                    _pending[name] = ("stop", 2); break;
                case "delete":
                    Assert.Equal(ServiceControllerStatus.Stopped, States[name].Status);
                    States[name] = States[name] with { Status = 0 };
                    _pending[name] = ("delete", 2); break;
                case "create":
                    Assert.False(States.ContainsKey(name)); // A pending deletion would fail here.
                    Assert.Equal("auto", args[7]);
                    States[name] = new Snapshot(args[3], CorruptCreate ? "wrong-account" : args[5], 2, ServiceControllerStatus.Stopped); break;
                case "start": States[name] = States[name] with { Status = ServiceControllerStatus.Running }; break;
            }
            return 0;
        }
    }
}
