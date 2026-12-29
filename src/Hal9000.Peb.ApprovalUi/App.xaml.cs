using System.IO;
using System.Text.Json;
using System.Windows;

namespace Hal9000.Peb.ApprovalUi;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Program enters the required private desktop before WPF is constructed.
        string? requestFilePath = null;
        string? nonce = null;
        for (int i = 0; i < e.Args.Length; i++)
        {
            switch (e.Args[i])
            {
                case "--request-file" when i + 1 < e.Args.Length: requestFilePath = e.Args[++i]; break;
                case "--nonce" when i + 1 < e.Args.Length: nonce = e.Args[++i]; break;
            }
        }
        if (requestFilePath is null || nonce is null)
        {
            Console.Error.WriteLine("HAL9000 ApprovalUi: missing required arguments.");
            Shutdown(2);
            return;
        }
        ApprovalRequestData data;
        try
        {
            data = JsonSerializer.Deserialize<ApprovalRequestData>(File.ReadAllText(requestFilePath),
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true })
                ?? throw new InvalidDataException("Deserialize returned null.");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"HAL9000 ApprovalUi: failed to read request file: {ex.Message}");
            Shutdown(2);
            return;
        }
        new ApprovalWindow(data, nonce).Show();
    }
}
