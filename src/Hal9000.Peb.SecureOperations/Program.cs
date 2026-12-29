using System.Runtime.CompilerServices;
using Hal9000.Peb.Desktop;

namespace Hal9000.Peb.SecureOperations;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Validate before creating UI; never include input values in diagnostics.
        if (!SecureOperationOptions.TryParse(args, out _, out string error))
        {
            App.WriteSanitizedResult(new { success = false, errorCode = error });
            return 64;
        }
        try
        {
            return PrivateDesktop.Run("PEB-Credential-", RunApplication);
        }
        catch
        {
            App.WriteSanitizedResult(new { success = false, errorCode = "SECURE_DESKTOP_STARTUP_FAILED" });
            return 70;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int RunApplication()
    {
        System.Windows.Media.RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
        return new App().Run();
    }
}
