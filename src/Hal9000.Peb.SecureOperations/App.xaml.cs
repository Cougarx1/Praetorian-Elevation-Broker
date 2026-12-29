using System.IO;
using Hal9000.Peb.Desktop;
using System.Text;
using System.Text.Json;
using System.Windows;

namespace Hal9000.Peb.SecureOperations;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ShutdownMode = ShutdownMode.OnExplicitShutdown;

        if (!SecureOperationOptions.TryParse(e.Args, out SecureOperationOptions? options, out string error))
        {
            WriteSanitizedResult(new { success = false, errorCode = error });
            Shutdown(64);
            return;
        }

        // Program enters the private desktop before WPF constructs dispatcher windows.
        var window = new SecureCredentialWindow(options!);
        window.Completed += (_, result) =>
        {
            WriteSanitizedResult(result);
            window.Close();
            Shutdown(result.Success ? 0 : result.Cancelled ? 10 : 1);
        };
        MainWindow = window;
        window.Show();
    }

    internal static void SwitchToCurrentDesktop() => PrivateDesktop.SwitchCurrent();

    internal static void WriteSanitizedResult(object result)
    {
        try
        {
            using Stream stdout = Console.OpenStandardOutput();
            using var writer = new StreamWriter(stdout, new UTF8Encoding(false), leaveOpen: true)
                { AutoFlush = true };
            writer.WriteLine(JsonSerializer.Serialize(result));
        }
        catch { }
    }

}

internal sealed record SecureOperationOptions(string Operation, string? AccountName)
{
    internal static bool TryParse(string[] args, out SecureOperationOptions? options, out string error)
    {
        options = null;
        error = "INVALID_ARGUMENTS";
        string? operation = null;
        string? account = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--operation" when i + 1 < args.Length: operation = args[++i]; break;
                case "--account-name" when i + 1 < args.Length: account = args[++i]; break;
                default: return false;
            }
        }

        if (operation is not ("create-local-user" or "validate-secret-entry")) return false;
        if (operation == "create-local-user" && !LocalAccountProvisioner.IsValidAccountName(account))
        {
            error = "INVALID_ACCOUNT_NAME";
            return false;
        }
        options = new SecureOperationOptions(operation, account);
        error = string.Empty;
        return true;
    }
}

internal sealed record SecureOperationResult(
    bool Success, bool Cancelled, string Operation, string? AccountName,
    string? AccountSid, string? ErrorCode);
