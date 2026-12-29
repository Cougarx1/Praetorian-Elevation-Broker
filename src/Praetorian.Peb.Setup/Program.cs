using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Praetorian.Peb.Setup;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        using var mutex = new Mutex(true, @"Global\Praetorian.PEB.Setup", out bool first);
        if (!first) { MessageBox.Show("PEB setup is already open.", "Praetorian PEB"); return; }
        var app = new Application();
        app.Run(new SetupWindow());
    }
}

internal sealed class SetupWindow : Window
{
    private readonly TextBox _account = new();
    private readonly CheckBox _setupHashConsent = new() { Content = "Before opening setup, I verified its SHA-256 against independently authenticated Praetorian release metadata." };
    private readonly TextBox _resolved = new() { IsReadOnly = true };
    private readonly Button _verifyOperator = new() { Content = "Verify operator", IsEnabled = false };
    private readonly CheckBox _operatorConsent = new() { Content = "Use this account as the PEB operator (the person who approves requests)." };
    private readonly CheckBox _trustConsent = new() { Content = "I authorize installation of the displayed public Praetorian certificates on this computer.", IsEnabled = false };
    private readonly TextBlock _runtimeStatus = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _trustAuthorization = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBox _root = new() { IsReadOnly = true };
    private readonly TextBox _issuer = new() { IsReadOnly = true };
    private readonly TextBlock _rootIdentity = new() { Text = "Root certificate: awaiting Check installation.", TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _issuerIdentity = new() { Text = "Issuing certificate: awaiting Check installation.", TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _installed = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _next = new() { TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold };
    private readonly Button _cancel = new() { Content = "Cancel", Padding = new Thickness(18, 9, 18, 9), Margin = new Thickness(12, 0, 0, 0) };
    private readonly TextBlock _trustStatus = new() { Text = "Not yet checked.", TextWrapping = TextWrapping.Wrap };
    private readonly TextBox _progress = new() { IsReadOnly = true, TextWrapping = TextWrapping.Wrap, Height = 100, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    private readonly TextBlock _summary = new() { Text = "Click 'Check installation' below to see what this computer needs.", TextWrapping = TextWrapping.Wrap };
    private readonly Button _inspect = new() { Content = "Check installation", Padding = new Thickness(18, 9, 18, 9) };
    private readonly Button _install = new() { Content = "Install", IsEnabled = false, Padding = new Thickness(28, 9, 28, 9) };
    private SetupEngine? _engine;
    private OperatorAccount? _selected;
    private bool _busy;
    private PreflightResult? _preflight;
    private bool _trustAuthenticationFailed;
    private bool _privateTrustFailed;
    private readonly Action<string> _showFailureDialog;
    private readonly Expander _certificateDetails = new() { Header = "Certificate details", Margin = new Thickness(0, 8, 0, 8) };
    private bool _trustDisclosureRequired;

    internal SetupWindow() : this(text => MessageBox.Show(text, "Setup could not complete", MessageBoxButton.OK, MessageBoxImage.Error)) { }

    // The offscreen harness substitutes only the modal presenter, never engine authorizations.
    internal SetupWindow(Action<string> showFailureDialog)
    {
        _showFailureDialog = showFailureDialog;
        Title = "Praetorian Elevation Broker Setup"; Width = 800; Height = 880;
        MaxWidth = SystemParameters.WorkArea.Width; MaxHeight = SystemParameters.WorkArea.Height;
        MinWidth = Math.Min(680, MaxWidth); MinHeight = Math.Min(600, MaxHeight);
        Icon = new BitmapImage(new Uri("pack://application:,,,/Praetorian-PEB-Setup;component/Branding/PEB-256.png"));
        WindowStartupLocation = WindowStartupLocation.CenterScreen; Background = Brushes.White;
        FontFamily = new FontFamily("Segoe UI"); FontSize = 14;
        foreach (var input in new[] { _account, _resolved, _root, _issuer })
        {
            input.MinHeight = 32; input.Padding = new Thickness(8, 5, 8, 5);
            input.Margin = new Thickness(0, 4, 0, 8);
            input.HorizontalScrollBarVisibility = ScrollBarVisibility.Auto;
        }
        _root.FontFamily = _issuer.FontFamily = new FontFamily("Consolas");
        _root.FontSize = _issuer.FontSize = 12;
        _resolved.TextWrapping = TextWrapping.Wrap;
        _resolved.Margin = new Thickness(0, 0, 0, 8);
        _resolved.FontSize = 12;
        foreach (var consent in new[] { _setupHashConsent, _operatorConsent, _trustConsent })
            consent.Content = new TextBlock { Text = (string)consent.Content, TextWrapping = TextWrapping.Wrap };
        foreach (var (element, id) in new (DependencyObject, string)[]
        {
            (_setupHashConsent, "SetupHashConsent"), (_account, "OperatorAccount"), (_operatorConsent, "OperatorConsent"), (_root, "RootFingerprint"),
            (_issuer, "IssuerFingerprint"), (_trustConsent, "TrustConsent"),
            (_inspect, "Inspect"), (_install, "Install"), (_progress, "Progress")
        }) AutomationProperties.SetAutomationId(element, id);
        AutomationProperties.SetAutomationId(_summary, "InstallationSummary");
        AutomationProperties.SetAutomationId(_runtimeStatus, "RuntimeStatus");
        AutomationProperties.SetAutomationId(_trustAuthorization, "TrustAuthorizationStatus");
        AutomationProperties.SetName(_progress, "Installation details and diagnostic messages");
        AutomationProperties.SetName(_account, "Intended Windows operator account");
        AutomationProperties.SetAutomationId(_trustStatus, "TrustVerificationStatus");
        AutomationProperties.SetAutomationId(_resolved, "OperatorSid");
        AutomationProperties.SetAutomationId(_verifyOperator, "VerifyOperator");
        AutomationProperties.SetAutomationId(_installed, "InstalledState");
        AutomationProperties.SetAutomationId(_next, "NextStep");
        AutomationProperties.SetAutomationId(_cancel, "Cancel");
        AutomationProperties.SetAutomationId(_rootIdentity, "RootCertificateIdentity");
        AutomationProperties.SetAutomationId(_issuerIdentity, "IssuerCertificateIdentity");
        AutomationProperties.SetName(_resolved, "Resolved Windows operator SID");
        var panel = new StackPanel { Margin = new Thickness(28) };
        var layout = new DockPanel();
        Content = layout;
        var logo = new Image
        {
            Source = new BitmapImage(new Uri("pack://application:,,,/Praetorian-PEB-Setup;component/Branding/Praetorian-Systems-Header.png")),
            Width = 250, Height = 70, Stretch = Stretch.Uniform,
            HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 12),
            Focusable = false, IsHitTestVisible = false
        };
        AutomationProperties.SetName(logo, "Praetorian Systems");
        panel.Children.Add(logo);
        panel.Children.Add(new TextBlock { Text = "Praetorian Elevation Broker", FontSize = 28, FontWeight = FontWeights.SemiBold });
        AddText(panel, "Version " + SetupPolicy.Version + " · Praetorian Systems · Private internal distribution");
        panel.Children.Add(_installed);
        AddText(panel, "Install or upgrade the signed Windows broker. Every later privileged request still needs your explicit approval.");
        Heading(panel, "Before you start");
        AddText(panel, "Before opening setup, compare its complete SHA-256 with independently authenticated Praetorian release information. If you have not done this, close setup now. Checking the box below cannot authenticate a program that is already running.");
        panel.Children.Add(_setupHashConsent);
        AddText(panel, "Checking prepares protected logs and inspects files; it does not install certificates, prerequisites or PEB.");
        panel.Children.Add(new Border { Background = new SolidColorBrush(Color.FromRgb(247, 244, 238)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(219, 199, 157)), BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(4), Padding = new Thickness(14), Margin = new Thickness(0, 10, 0, 8), Child = _summary });
        Heading(panel, "1  Confirm the Windows operator");
        AddText(panel, "Choose the person who will review requests. This may differ from the administrator authorizing setup. Enter DOMAIN\\user or COMPUTER\\user; no password is needed.");
        AddText(panel, "Setup automatically selects and verifies your current Windows account during Check installation. If this is the account you want to use, no additional verification is necessary.");
        AddText(panel, "If you change the account after checks complete, click 'Verify operator'. If Check installation failed, correct the account and run Check installation again.");
        AddText(panel, "Once the correct account is displayed and verified, check 'Use this account as the PEB operator' to confirm your choice.");
        _account.Text = InteractiveAccount.SuggestedName();
        panel.Children.Add(_account); panel.Children.Add(_verifyOperator);
        AddText(panel, "Resolved operator SID (select or copy):");
        panel.Children.Add(_resolved); panel.Children.Add(CopyButton(_resolved, "Copy SID", "CopyOperatorSid")); panel.Children.Add(_operatorConsent);
        _account.TextChanged += (_, _) => { _selected = null; _operatorConsent.IsChecked = false; _resolved.Clear(); RefreshActions(); };
        _verifyOperator.Click += (_, _) =>
        {
            _selected = null; _operatorConsent.IsChecked = false; _resolved.Clear();
            try
            {
                var account = InteractiveAccount.Resolve(_account.Text.Trim());
                SetupPolicy.RequireExistingOperator(_preflight?.ExistingOperator, account.Sid);
                _selected = account; _resolved.Text = account.Sid;
                if (_preflight is not null) _summary.Text = SetupPresentation.Preflight(_preflight, account);
            }
            catch (Exception ex) { if (_engine is not null) _engine.FailureStage = "operator resolution"; ShowFailure(ex, "operator resolution"); }
            RefreshActions();
        };
        Heading(panel, "2  Trust Praetorian Systems");
        AddText(panel, "PEB is digitally signed using Praetorian Systems' private certificate authority. Windows must trust this authority to validate the signed application. Setup identifies the included public certificates and verifies them automatically; no fingerprint entry is needed.");
        panel.Children.Add(_trustStatus);
        panel.Children.Add(_trustAuthorization);
        panel.Children.Add(_trustConsent);
        AddText(panel, "Certificate fingerprints are checked automatically; no manual fingerprint entry is required. You may optionally inspect Certificate details or open the official verification page for independent review.");
        var details = new StackPanel();
        details.Children.Add(_rootIdentity); details.Children.Add(_root); details.Children.Add(CopyButton(_root, "Copy Root fingerprint", "CopyRootFingerprint"));
        details.Children.Add(_issuerIdentity); details.Children.Add(_issuer); details.Children.Add(CopyButton(_issuer, "Copy Issuing fingerprint", "CopyIssuerFingerprint"));
        _certificateDetails.Content = details;
        AutomationProperties.SetAutomationId(_certificateDetails, "CertificateDetails");
        panel.Children.Add(_certificateDetails);
        AddText(panel, "Independent publisher reference: " + TrustReference.PageUrl);
        var verification = new Button { Content = "Open verification page", HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 4, 0, 8) };
        AutomationProperties.SetAutomationId(verification, "OpenTrustReference");
        verification.Click += (_, _) =>
        {
            try { Process.Start(new ProcessStartInfo(TrustReference.PageUrl) { UseShellExecute = true }); }
            catch { MessageBox.Show("Open this address in your browser: " + TrustReference.PageUrl, "Praetorian certificate reference"); }
        };
        panel.Children.Add(verification);
        Heading(panel, "3  Required components");
        AddText(panel, "Praetorian Elevation Broker requires Microsoft .NET 10 Desktop Runtime (x64).");
        AddText(panel, "Setup automatically checks whether the required runtime is installed. If missing, Setup will install the included Microsoft runtime as part of the PEB installation.");
        panel.Children.Add(_runtimeStatus);
        AddText(panel, "Selecting the installation action instructs Setup to install PEB and its necessary bundled prerequisites. Review the Microsoft license notices below before continuing. Microsoft Desktop Runtime 10.0.16 x64 is bundled and authenticated. Compatible .NET 10 installations are retained; no SDK is installed. A runtime restart request stops setup before PEB changes.");
        var license = new Button { Content = "View bundled Microsoft license notices", HorizontalAlignment = HorizontalAlignment.Left };
        license.Click += (_, _) => new Window
        {
            Owner = this, Title = "Microsoft component notices", Icon = Icon, Width = 720, Height = 600,
            MaxWidth = SystemParameters.WorkArea.Width, MaxHeight = SystemParameters.WorkArea.Height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Content = new TextBox { Text = ReadNotices(), IsReadOnly = true, TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(16) }
        }.ShowDialog();
        panel.Children.Add(license);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 20, 0, 12) };
        buttons.Children.Add(_inspect); buttons.Children.Add(_install);
        _cancel.Click += (_, _) => Close(); buttons.Children.Add(_cancel);
        _inspect.Margin = new Thickness(0, 0, 12, 0);
        var footer = new StackPanel { Margin = new Thickness(28, 0, 28, 16) };
        footer.Children.Add(_next); footer.Children.Add(buttons);
        footer.Children.Add(new TextBlock { Text = "Installation details", Margin = new Thickness(0, 0, 0, 4), FontWeight = FontWeights.SemiBold });
        footer.Children.Add(_progress);
        DockPanel.SetDock(footer, Dock.Bottom); layout.Children.Add(footer);
        layout.Children.Add(new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        _inspect.Click += async (_, _) => await CheckAsync();
        _install.Click += async (_, _) => await InstallAsync();
        foreach (var consent in new[] { _setupHashConsent, _operatorConsent, _trustConsent })
        { consent.Checked += (_, _) => RefreshActions(); consent.Unchecked += (_, _) => RefreshActions(); }
        Loaded += (_, _) =>
        {
            try
            {
                var states = SetupEngine.ReadServices();
                _installed.Text = states.Length == 0 ? "No registered PEB services detected. Select Check installation to verify installation state." :
                    "Detected installation (not yet verified):\n" + string.Join("\n", states.Select(s => s.Name + " v" + Path.GetFileName(Path.GetDirectoryName(s.Path.Trim('"'))) + ": " + s.State));
            }
            catch { _installed.Text = "Installed state could not be read. Select Check installation for diagnostics."; }
        };
        RefreshActions();
        Closing += (_, args) => { if (_busy) { args.Cancel = true; MessageBox.Show("Setup is completing a system operation. Wait for the result before closing."); } };
    }
    private static void Heading(Panel panel, string text) => panel.Children.Add(new TextBlock { Text = text, FontSize = 18, Foreground = new SolidColorBrush(Color.FromRgb(116, 32, 32)), FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 18, 0, 8) });
    private static void AddText(Panel panel, string text) => panel.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 5, 0, 7) });
    private void Progress(string text) => Dispatcher.Invoke(() => { _progress.AppendText(text + Environment.NewLine); _progress.ScrollToEnd(); });
    private static Button CopyButton(TextBox source, string title, string id)
    {
        var button = new Button { Content = title, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 8) };
        AutomationProperties.SetAutomationId(button, id);
        button.IsEnabled = source.Text.Length != 0;
        source.TextChanged += (_, _) => button.IsEnabled = source.Text.Length != 0;
        button.Click += (_, _) => { try { Clipboard.SetText(source.Text); } catch (ExternalException) { MessageBox.Show("Clipboard is busy. Select the value and copy it again.", "Copy value"); } };
        return button;
    }
    private void RefreshActions()
    {
        _inspect.IsEnabled = !_busy && _preflight is null && _setupHashConsent.IsChecked == true;
        _account.IsEnabled = !_busy && _preflight?.AlreadyInstalled != true;
        _verifyOperator.IsEnabled = !_busy && _preflight is not null && _selected is null && !_preflight.AlreadyInstalled;
        _operatorConsent.IsEnabled = !_busy && _selected is not null && _preflight?.AlreadyInstalled != true;
        _trustConsent.IsEnabled = !_busy && _preflight is { NeedsTrust: true, TrustReferenceVerified: true, AlreadyInstalled: false };
        _trustConsent.Visibility = _preflight is { NeedsTrust: true, TrustReferenceVerified: true, AlreadyInstalled: false } ? Visibility.Visible : Visibility.Collapsed;
        _trustAuthorization.Text = _privateTrustFailed ? SetupPresentation.PrivateTrustFailureGuidance :
            _trustAuthenticationFailed ? "No certificate installation is authorized. Correct the failure and run Check installation again." : SetupPresentation.TrustAuthorization(_preflight);
        if (_privateTrustFailed) _trustStatus.Text = SetupPresentation.PrivateTrustFailure;
        else if (_trustAuthenticationFailed) _trustStatus.Text = SetupPresentation.AuthenticationFailure;
        else if (_preflight is not null) _trustStatus.Text = SetupPresentation.TrustStatus(_preflight);
        bool disclose = _preflight is { NeedsTrust: true, TrustReferenceVerified: true, AlreadyInstalled: false };
        if (disclose != _trustDisclosureRequired) _certificateDetails.IsExpanded = disclose;
        _trustDisclosureRequired = disclose;
        _install.Content = SetupPresentation.InstallAction(_preflight);
        _runtimeStatus.Text = SetupPresentation.RuntimeStatus(_preflight);
        _setupHashConsent.IsEnabled = !_busy;
        _install.IsEnabled = !_busy && SetupPresentation.CanInstall(_preflight, _selected is not null, _setupHashConsent.IsChecked == true,
            _operatorConsent.IsChecked == true, _trustConsent.IsChecked == true);
        _next.Text = _trustAuthenticationFailed || _privateTrustFailed ? "Installation is blocked. Review Installation details and resolve the failure before running Check installation again." :
            _busy ? "Working. Wait for the verified result; do not close setup." : SetupPresentation.NextStep(_preflight, _selected is not null,
            _setupHashConsent.IsChecked == true, _operatorConsent.IsChecked == true, _trustConsent.IsChecked == true);
        _cancel.Content = _preflight?.AlreadyInstalled == true ? "Close" : "Cancel";
    }
    private void Busy(bool busy) { _busy = busy; RefreshActions(); }
    private async Task CheckAsync()
    {
        if (_preflight is not null) { RefreshActions(); return; }
        _trustAuthenticationFailed = false;
        _privateTrustFailed = false;
        Busy(true); _selected = null; _operatorConsent.IsChecked = false; _resolved.Clear();
        // A new inspection requires fresh consent if private trust is still missing.
        _trustConsent.IsChecked = false;
        try
        {
            if (_engine is not null) _engine.FailureStage = "authorization";
            SetupPolicy.RequireSetupHashVerification(_setupHashConsent.IsChecked == true);
            _engine ??= new SetupEngine(Progress);
            _engine.FailureStage = "operator resolution";
            var account = InteractiveAccount.Resolve(_account.Text.Trim());
            var result = await Task.Run(() => _engine.InspectAsync(account));
            _preflight = result; _selected = account; _resolved.Text = account.Sid;
            _trustConsent.IsEnabled = result.NeedsTrust;
            _install.Content = SetupPresentation.InstallAction(result);
            _summary.Text = SetupPresentation.Preflight(result, account);
            if (result.InstalledVersion is not null) _installed.Text = "Installed version: " + result.InstalledVersion + (result.ServiceSummary is null ? "" : "\n" + result.ServiceSummary);
            Progress(result.AlreadyInstalled ? result.Description + " Select Close to exit setup." : result.Description + " Confirm the operator and any required authorizations, then select " + _install.Content + ".");
        }
        catch (Exception ex) { ShowFailure(ex, _engine?.FailureStage ?? "setup initialization"); }
        finally { ShowTrust(); Busy(false); if (_preflight is { AlreadyInstalled: false }) _operatorConsent.BringIntoView(); }
    }
    private async Task InstallAsync()
    {
        if (_selected is null || _engine is null || _operatorConsent.IsChecked != true) return;
        Busy(true);
        try
        {
            bool trust = _trustConsent.IsChecked == true;
            bool hashVerified = _setupHashConsent.IsChecked == true, operatorConfirmed = _operatorConsent.IsChecked == true;
            var account = _selected;
            string result = await Task.Run(() => _engine.InstallAsync(account, hashVerified, operatorConfirmed, trust));
            _summary.Text = result;
            Progress(result);
            ShowResult(result + "\n\nLog: " + _engine.LogPath);
            if (_engine.InstallationCompleted) { Busy(false); Close(); return; }
            _preflight = null;
            _selected = null; _operatorConsent.IsChecked = false;
        }
        catch (Exception ex) { _selected = null; _preflight = null; ShowFailure(ex, _engine?.FailureStage ?? "setup initialization"); }
        finally { ShowTrust(); Busy(false); }
    }
    private void ShowTrust()
    {
        if (_engine is null) return;
        if (_engine.RootDetails is { } root) { _root.Text = root.Sha256Der; _rootIdentity.Text = root.Name + "\nSHA-256 (DER), destination: " + root.Destination; }
        if (_engine.IssuerDetails is { } issuer) { _issuer.Text = issuer.Sha256Der; _issuerIdentity.Text = issuer.Name + "\nSHA-256 (DER), destination: " + issuer.Destination; }
        _trustStatus.Text = _privateTrustFailed ? SetupPresentation.PrivateTrustFailure :
            _trustAuthenticationFailed ? SetupPresentation.AuthenticationFailure : _preflight is null ? _engine.TrustStatus : SetupPresentation.TrustStatus(_preflight);
    }
    private void ShowResult(string text)
    {
        var dialog = new Window { Owner = this, Title = "PEB setup result", Icon = Icon, Width = 600, SizeToContent = SizeToContent.Height,
            MaxHeight = SystemParameters.WorkArea.Height, MaxWidth = SystemParameters.WorkArea.Width, WindowStartupLocation = WindowStartupLocation.CenterOwner };
        var layout = new DockPanel { Margin = new Thickness(20) };
        var finish = new Button { Content = _engine?.InstallationCompleted == true ? "Finish" : "Close", IsDefault = true, IsCancel = true,
            HorizontalAlignment = HorizontalAlignment.Right, Padding = new Thickness(24, 8, 24, 8), Margin = new Thickness(0, 16, 0, 0) };
        AutomationProperties.SetAutomationId(finish, "Finish");
        finish.Click += (_, _) => dialog.Close();
        DockPanel.SetDock(finish, Dock.Bottom); layout.Children.Add(finish);
        layout.Children.Add(new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap } });
        dialog.Content = layout; dialog.ShowDialog();
    }
    private void ShowFailure(Exception ex, string stage)
    {
        _trustAuthenticationFailed = stage is "independent trust authentication" or "existing installation and trust inspection";
        // This stage can follow explicit consent and a partial certificate import.
        // Do not reuse pre-authorization wording or imply an automatic rollback.
        _privateTrustFailed = stage == "private certificate trust";
        string reason = _engine is null ? SetupFailure.Describe(stage, ex) : _engine.RecordFailure(ex);
        string guidance = (_engine is null ? "\nNo protected setup log was initialized. Retain the installation details below." : "\nLog: " + _engine.LogPath) + "\nNo automatic rollback is claimed. Preserve protected state and inspect the log before retrying.";
        _summary.Text = SetupFailure.ForUser(stage, ex);
        Progress(reason + guidance);
        RefreshActions();
        _showFailureDialog(_summary.Text + guidance);
    }
    private string ReadNotices()
    {
        if (_engine is null) return "Select Check installation to inspect the signed bundle first. Microsoft component notices are then available here before you select Install PEB or Upgrade PEB.";
        return SetupPolicy.ComponentNotices.All(name => File.Exists(Path.Combine(_engine.WorkDirectory, name)))
            ? string.Join("\n\n", SetupPolicy.ComponentNotices.Select(name => File.ReadAllText(Path.Combine(_engine.WorkDirectory, name))))
            : "Component notices are unavailable. Do not select Install PEB or Upgrade PEB; close setup and obtain the complete authorized package.";
    }
}

internal static class InteractiveAccount
{
    internal static OperatorAccount Resolve(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || !name.Contains('\\')) throw SetupFailure.Refuse("Enter a qualified Windows account, such as COMPUTER\\user or DOMAIN\\user.");
        var sid = (SecurityIdentifier)new NTAccount(name).Translate(typeof(SecurityIdentifier));
        if (!sid.IsAccountSid()) throw SetupFailure.Refuse("Select an individual Windows operator account.");
        // LookupAccountName exposes whether the resolved SID is a user, rather than an account-domain group.
        uint sidSize = 0, domainSize = 0;
        _ = LookupAccountName(null, name, null, ref sidSize, null, ref domainSize, out _);
        byte[] buffer = new byte[sidSize]; var domain = new System.Text.StringBuilder((int)domainSize);
        if (!LookupAccountName(null, name, buffer, ref sidSize, domain, ref domainSize, out int use) || use != 1)
            throw SetupFailure.Refuse("The selected identity is not a Windows user account.");
        return new(((NTAccount)sid.Translate(typeof(NTAccount))).Value, sid.Value);
    }
    internal static string SuggestedName()
    {
        int session = Process.GetCurrentProcess().SessionId;
        string user = Query(session, 5), domain = Query(session, 7);
        // No fallback to WindowsIdentity: over-the-shoulder elevation may be another administrator.
        return user.Length == 0 || domain.Length == 0 ? "" : domain + "\\" + user;
    }
    private static string Query(int session, int kind)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, kind, out IntPtr buffer, out _)) return "";
        try { return Marshal.PtrToStringUni(buffer) ?? ""; } finally { WTSFreeMemory(buffer); }
    }
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "WTSQuerySessionInformationW")]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int kind, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr buffer);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupAccountName(string? system, string name, byte[]? sid, ref uint sidSize, System.Text.StringBuilder? domain, ref uint domainSize, out int use);
}
