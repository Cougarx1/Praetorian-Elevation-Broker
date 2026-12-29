using System.Runtime.CompilerServices;
using Hal9000.Peb.Desktop;

namespace Hal9000.Peb.ApprovalUi;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            // Start the entire process on its private desktop before creating WPF.
            return PrivateDesktop.Run(args.Contains("--secure-desktop", StringComparer.Ordinal)
                ? "PEB-Approve-" : null, RunApplication);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ApprovalUi] Startup failed closed: {ex.Message}");
            return 70;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunApplication()
    {
        // Private desktops must not depend on the default desktop's GPU compositor.
        System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
