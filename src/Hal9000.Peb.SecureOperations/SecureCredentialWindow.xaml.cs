using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Windows;

namespace Hal9000.Peb.SecureOperations;

public partial class SecureCredentialWindow : Window
{
    private readonly SecureOperationOptions _options;
    private bool _completed;
    internal event EventHandler<SecureOperationResult>? Completed;

    internal SecureCredentialWindow(SecureOperationOptions options)
    {
        _options = options;
        InitializeComponent();
        OperationText.Text = options.Operation == "create-local-user"
            ? $"Create local account: {options.AccountName}"
            : "Validate protected secret-entry mechanics (no account will be created)";
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        try { App.SwitchToCurrentDesktop(); Password.Focus(); }
        catch { Finish(false, false, null, "SECURE_DESKTOP_SWITCH_FAILED"); }
    }

    private void OnContinue(object sender, RoutedEventArgs e)
    {
        ValidationMessage.Text = string.Empty;
        using SecureString first = Password.SecurePassword.Copy();
        using SecureString second = Confirmation.SecurePassword.Copy();
        if (first.Length < 12)
        {
            ValidationMessage.Text = "Password must contain at least 12 characters.";
            return;
        }
        if (!LocalAccountProvisioner.SecureEquals(first, second))
        {
            ValidationMessage.Text = "The passwords do not match.";
            return;
        }

        Password.Clear();
        Confirmation.Clear();

        if (_options.Operation == "validate-secret-entry")
        {
            Finish(true, false, null, null);
            return;
        }

        LocalAccountResult result = LocalAccountProvisioner.Create(_options.AccountName!, first);
        Finish(result.Success, false, result.AccountSid, result.ErrorCode);
    }

    private void OnCancel(object sender, RoutedEventArgs e) => Finish(false, true, null, "OWNER_CANCELLED");

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        Password.Clear();
        Confirmation.Clear();
        if (!_completed)
        {
            e.Cancel = true;
            Finish(false, true, null, "OWNER_CANCELLED");
        }
    }

    private void Finish(bool success, bool cancelled, string? sid, string? error)
    {
        if (_completed) return;
        _completed = true;
        Completed?.Invoke(this, new SecureOperationResult(
            success, cancelled, _options.Operation, _options.AccountName, sid, error));
    }
}
