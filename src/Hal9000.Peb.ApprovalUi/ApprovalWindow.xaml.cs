using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using Hal9000.Peb.Desktop;

namespace Hal9000.Peb.ApprovalUi;

/// <summary>
/// Approval dialog for HAL9000 PEB Phase 2b.
/// <para>
/// The window writes one line to stdout when the user decides:
/// <c>APPROVED:{nonce}</c> (exit code 0) or <c>DENIED:{nonce}</c> (exit code 1).
/// Core reads that line to obtain the nonce-verified decision.
/// </para>
/// <para>
/// The window also calls <c>SwitchDesktop</c> on its own desktop handle in <c>Loaded</c>
/// so that Core never has to guess when the UI is ready — the desktop switches at the
/// precise moment WPF has painted the first frame.
/// </para>
/// </summary>
public partial class ApprovalWindow : Window
{
    private readonly ApprovalRequestData _data;
    private readonly string              _nonce;
    private          bool                _decided;
    private          bool                _fieldsPopulated;
    private          bool                _reviewResetPending;

    public ApprovalWindow(ApprovalRequestData data, string nonce)
    {
        _data  = data;
        _nonce = nonce;
        InitializeComponent();
        SourceInitialized += (_, _) => ApprovalPlacement.Attach(this);
        RequestScroll.SizeChanged += (_, _) => SizeCommandPane();
        Loaded += OnLoaded;
    }

    private void OnLoaded(object sender, RoutedEventArgs e)
    {
        PopulateRequestFields();

        // ── Make the Deny button the keyboard focus (extra safety). ─────────
        DenyButton.Focus();

        // ── Switch the visible desktop to this one the moment the UI is
        //    ready. This avoids Core having to predict when WPF has painted.
        PrivateDesktop.SwitchCurrent();
    }

    private void PopulateRequestFields()
    {
        _fieldsPopulated = false;
        ApproveButton.IsEnabled = false;
        // The compact field separates values with spaces. Never reconstruct a
        // shell command from it. Full Command shows the actual argument vector.
        ReasonText.Text = _data.Reason;
        RunnerText.Text = _data.Runner;
        ExeText.Text    = _data.Executable;
        ArgsText.Text   = _data.Arguments.Count == 0
                              ? "(none)"
                              : string.Join(" ", _data.Arguments);
        CommandLabel.Text = ArgumentLabel;
        FullExecutable.Text = _data.Executable;
        CwdText.Text    = _data.WorkingDirectory;
        TokenText.Text  = _data.TokenMode switch
        {
            "UserElevated" => $"{Environment.UserName}  (linked-elevated token, Phase 2a/2b)",
            "LocalSystem"  => "NT AUTHORITY\\SYSTEM  ⚠ highest-privilege token",
            _              => _data.TokenMode
        };
        ClientText.Text = _data.ClientId;
        HashText.Text   = _data.CommandHash;
        TimeText.Text   = _data.RequestedAt;
        // Real text must be measured before an empty or stale viewport can authorize.
        ReviewContent.InvalidateMeasure();
        ResetReview();
        _fieldsPopulated = true;
    }

    private string ArgumentLabel => _data.Arguments.Count switch
    {
        0 => "Arguments",
        1 => _data.Arguments[0].Length == 0 ? "Arguments (one empty string)" : "Arguments (1)",
        _ => $"Arguments ({_data.Arguments.Count}) · joined by spaces"
    };

    private void SizeCommandPane()
    {
        // Leave room for context even on a short RDP desktop.
        ArgsScroll.MaxHeight = Math.Clamp(RequestScroll.ActualHeight * 0.65, 1,
            FullCommand.Visibility == Visibility.Visible ? 360 : 112);
    }

    private void OnViewCommand(object sender, RoutedEventArgs e)
    {
        bool full = FullCommand.Visibility != Visibility.Visible;
        ResetReview();
        FullArguments.ItemsSource = full ? _data.Arguments : null;
        ArgsText.Visibility = full ? Visibility.Collapsed : Visibility.Visible;
        FullCommand.Visibility = full ? Visibility.Visible : Visibility.Collapsed;
        ViewCommand.Content = full ? "Show Arguments" : "View Full Command";
        CommandLabel.Text = full ? $"Full command · Arguments ({_data.Arguments.Count})" : ArgumentLabel;
        SizeCommandPane();
        Dispatcher.InvokeAsync(() => ArgsScroll.BringIntoView(),
            System.Windows.Threading.DispatcherPriority.Loaded);
    }

    private void ResetReview()
    {
        _reviewResetPending = true;
        ApproveButton.IsEnabled = false;
        ArgsScroll.ScrollToTop();
        RequestScroll.ScrollToTop();
    }

    private static bool Measured(UIElement item) => item.IsMeasureValid && item.IsArrangeValid;

    private bool Reviewed(ScrollViewer viewer) => ApprovalReviewGate.IsReady(_fieldsPopulated,
        Measured(viewer) && viewer.ScrollableWidth == 0,
        viewer.ExtentHeight, viewer.ViewportHeight, viewer.VerticalOffset, viewer.ViewportWidth);

    private bool CanApproveRequest() => !_decided && _fieldsPopulated && !_reviewResetPending &&
        Reviewed(RequestScroll) && Reviewed(ArgsScroll) && Measured(ReviewContent) && Measured(CommandContent) &&
        Measured(ReasonText) && Measured(RunnerText) && Measured(ExeText) && Measured(CwdText) &&
        Measured(TokenText) && Measured(ClientText) && Measured(HashText) && Measured(TimeText) &&
        (FullCommand.Visibility == Visibility.Visible
            ? Measured(FullCommand) && Measured(FullExecutable) && Measured(FullArguments)
            : Measured(ArgsText));

    private void UpdateReviewGate()
    {
        if (_reviewResetPending && RequestScroll.VerticalOffset == 0 && ArgsScroll.VerticalOffset == 0)
            _reviewResetPending = false;
        if (ApproveButton is not null) ApproveButton.IsEnabled = CanApproveRequest();
    }

    private void OnReviewScrollChanged(object sender, ScrollChangedEventArgs e)
    {
        // The argument viewer's ScrollChanged event bubbles through RequestScroll.
        if (_fieldsPopulated && (e.ExtentHeightChange != 0 || e.ExtentWidthChange != 0 ||
            e.ViewportHeightChange != 0 || e.ViewportWidthChange != 0))
        {
            // WPF may retain an end-anchored offset when content grows or the viewport
            // changes. Require a fresh review instead of treating that automatic move as review.
            ResetReview();
        }
        UpdateReviewGate();
    }
    private void OnReviewLayoutUpdated(object? sender, EventArgs e) => UpdateReviewGate();

    private void OnReviewKeyDown(object sender, KeyEventArgs e)
    {
        // Allow review scrolling while the safe-default Deny button holds focus.
        if (Keyboard.Modifiers != ModifierKeys.None) return;
        if (e.Key is not (Key.PageDown or Key.PageUp)) return;
        PageReview(e.Key == Key.PageDown);
        e.Handled = true;
    }

    private void PageReview(bool down)
    {
        // Page through the nested content in reading order without moving focus
        // away from Deny, even if the mouse has scrolled past the argument pane.
        if (down ? ArgsScroll.VerticalOffset < ArgsScroll.ScrollableHeight : ArgsScroll.VerticalOffset > 0)
        {
            double top = ArgsScroll.TranslatePoint(new Point(), RequestScroll).Y;
            if (top < -1 || top + ArgsScroll.ActualHeight > RequestScroll.ViewportHeight + 1)
            {
                double page = RequestScroll.ViewportHeight;
                RequestScroll.ScrollToVerticalOffset(RequestScroll.VerticalOffset + Math.Clamp(top, -page, page));
                return;
            }
            if (down) ArgsScroll.PageDown();
            else ArgsScroll.PageUp();
            return;
        }
        if (down) RequestScroll.PageDown();
        else RequestScroll.PageUp();
    }

    private void OnArgumentWheel(object sender, MouseWheelEventArgs e)
    {
        // At a pane boundary keep scrolling the surrounding metadata.
        if (e.Delta > 0 && ArgsScroll.VerticalOffset == 0) RequestScroll.LineUp();
        else if (e.Delta < 0 && ArgsScroll.VerticalOffset == ArgsScroll.ScrollableHeight) RequestScroll.LineDown();
        else return;
        e.Handled = true;
    }

    private void OnApprove(object sender, RoutedEventArgs e)
    {
        // Recheck at the decision sink; stale enabled state or a routed click is insufficient.
        if (!CanApproveRequest()) return;
        _decided = true;
        Console.WriteLine($"APPROVED:{_nonce}");
        Console.Out.Flush();
        Application.Current.Shutdown(0);
    }

    private void OnDeny(object sender, RoutedEventArgs e)
    {
        if (_decided) return;   // guard against double-fire (IsCancel path)
        _decided = true;
        Console.WriteLine($"DENIED:{_nonce}");
        Console.Out.Flush();
        Application.Current.Shutdown(1);
    }

    /// <summary>
    /// Any close path (Alt+F4, window-manager close) that did not go through
    /// <see cref="OnDeny"/> is still treated as denial.
    /// </summary>
    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_decided)
        {
            _decided = true;
            Console.WriteLine($"DENIED:{_nonce}");
            Console.Out.Flush();
            // Don't call Shutdown here — let OnLastWindowClose do it naturally.
        }
        base.OnClosing(e);
    }
}
