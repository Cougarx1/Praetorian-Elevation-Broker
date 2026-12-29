using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using Xunit;
using Hal9000.Peb.Desktop;

namespace Hal9000.Peb.Tests;

public sealed class PrivateDesktopStartupTests
{
    [Theory]
    [InlineData(null)]
    [InlineData("winsta0\\Default")]
    [InlineData("winsta0\\PEB-Approve-not-a-guid")]
    [InlineData("other\\PEB-Approve-00112233445566778899aabbccddeeff")]
    [InlineData("winsta0\\PEB-Credential-00112233445566778899aabbccddeeff")]
    public void UnexpectedStartupDesktopCannotClaimApprovalIsolation(string? desktop)
        => Assert.False(PrivateDesktop.IsPrivateStartupDesktop(desktop, "PEB-Approve-"));

    [Fact]
    public void ExactPrivateStartupDesktopIsRecognized()
        => Assert.True(PrivateDesktop.IsPrivateStartupDesktop(
            "winsta0\\PEB-Approve-00112233445566778899aabbccddeeff", "PEB-Approve-"));

    [Theory]
    [InlineData("")]
    [InlineData("plain")]
    [InlineData("C:\\path with spaces\\")]
    [InlineData("embedded \"quote\" and \\\" slash")]
    public void RelaunchPreservesArgumentBytes(string argument)
    {
        IntPtr argv = CommandLineToArgvW("test.exe " + PrivateDesktop.QuoteArgument(argument), out int count);
        Assert.NotEqual(IntPtr.Zero, argv);
        try
        {
            Assert.Equal(2, count);
            Assert.Equal(argument, Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, IntPtr.Size)));
        }
        finally { LocalFree(argv); }
    }

    [SkippableFact]
    public async Task ActualUiEntryPointEntersPrivateDesktopBeforeWpfStartup()
    {
        Skip.If(Process.GetCurrentProcess().SessionId == 0, "Native desktop test requires an interactive session.");
        IntPtr desktop = OpenInputDesktop(0, false, 0x0101);
        Skip.If(desktop == IntPtr.Zero, "Input desktop is unavailable on this runner.");
        CloseDesktop(desktop);

        // WPF installs process-wide state. Exercise the real entry point in its own
        // process, just as Helper does, instead of moving a testhost's WPF threads.
        DirectoryInfo? root = new(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "HAL9000.PEB.sln")))
            root = root.Parent;
        Assert.NotNull(root);
        string configuration = typeof(PrivateDesktopStartupTests).Assembly
            .GetCustomAttribute<AssemblyConfigurationAttribute>()!.Configuration;
        string exe = Path.Combine(root.FullName, "src", "Hal9000.Peb.ApprovalUi", "bin",
            configuration, "net10.0-windows", "Hal9000.Peb.ApprovalUi.exe");
        Assert.True(File.Exists(exe));
        string absent = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "absent.json");
        var start = new ProcessStartInfo(exe)
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in new[] { "--request-file", absent, "--nonce", "startup-regression", "--secure-desktop" })
            start.ArgumentList.Add(arg);
        using var process = Process.Start(start)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try { await process.WaitForExitAsync(timeout.Token); }
        finally { if (!process.HasExited) process.Kill(entireProcessTree: true); }
        string stderr = await process.StandardError.ReadToEndAsync();
        Assert.Equal(2, process.ExitCode); // Desktop succeeded; absent request fails closed before displaying UI.
        Assert.Contains("failed to read request file", stderr);
        Assert.DoesNotContain("Startup failed closed", stderr);
        Assert.Empty(await process.StandardOutput.ReadToEndAsync());
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgvW(string command, out int count);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
