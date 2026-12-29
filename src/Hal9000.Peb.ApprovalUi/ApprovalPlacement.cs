using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace Hal9000.Peb.ApprovalUi;

// Keep all coordinates in physical pixels. WPF work-area properties describe only
// the primary monitor and cannot position a dialog on a negative-origin display.
internal static class ApprovalPlacement
{
    private const int DisplayChange = 0x007E, SettingChange = 0x001A, WindowPosChanged = 0x0047,
                      DpiChanged = 0x02E0, EnterSizeMove = 0x0231, ExitSizeMove = 0x0232;

    internal static void Attach(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        var source = HwndSource.FromHwnd(handle)!;
        bool pending = false, dragging = false;
        nint OnMessage(nint hwnd, int msg, nint w, nint l, ref bool handled)
        {
            if (msg == EnterSizeMove) dragging = true;
            if (msg == ExitSizeMove) dragging = false;
            if (!pending && !dragging && msg is DisplayChange or SettingChange or DpiChanged or ExitSizeMove or WindowPosChanged)
            {
                // Apply after WPF has processed Windows' suggested DPI rectangle.
                pending = true;
                window.Dispatcher.InvokeAsync(() =>
                {
                    if (!source.IsDisposed && !dragging) Fit(handle, false);
                    pending = false;
                });
            }
            return 0;
        }
        source.AddHook(OnMessage);
        window.Closed += (_, _) => { if (!source.IsDisposed) source.RemoveHook(OnMessage); };
        Fit(handle, true);
    }

    internal static Rect Bounds(Rect work, Point origin, double scale, bool center)
    {
        double width = Math.Min(work.Width, Math.Round(740 * scale));
        double height = Math.Min(work.Height, Math.Round(680 * scale));
        return new Rect(
            center ? work.Left + Math.Floor((work.Width - width) / 2) : Math.Clamp(origin.X, work.Left, work.Right - width),
            center ? work.Top + Math.Floor((work.Height - height) / 2) : Math.Clamp(origin.Y, work.Top, work.Bottom - height),
            width, height);
    }

    private static void Fit(nint handle, bool center)
    {
        const uint nearest = 2, noZOrder = 4, noActivate = 16;
        var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        uint dpi = GetDpiForWindow(handle);
        if (dpi == 0 || !GetWindowRect(handle, out var current) ||
            !GetMonitorInfoW(MonitorFromWindow(handle, nearest), ref info))
            throw new InvalidOperationException("Cannot determine the approval window work area.");
        var work = info.Work;
        var target = Bounds(new Rect(work.Left, work.Top, work.Right - work.Left, work.Bottom - work.Top),
            new Point(current.Left, current.Top), dpi / 96d, center);
        if (target.Left == current.Left && target.Top == current.Top &&
            target.Right == current.Right && target.Bottom == current.Bottom) return;
        if (!SetWindowPos(handle, 0, (int)target.X, (int)target.Y, (int)target.Width,
                (int)target.Height, noZOrder | noActivate))
            throw new InvalidOperationException("Cannot fit the approval window to the display.");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PixelRect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo { public int Size; public PixelRect Monitor, Work; public uint Flags; }

    [DllImport("user32.dll")] private static extern nint MonitorFromWindow(nint handle, uint flags);
    [DllImport("user32.dll")] private static extern bool GetMonitorInfoW(nint monitor, ref MonitorInfo info);
    [DllImport("user32.dll")] private static extern uint GetDpiForWindow(nint handle);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(nint handle, out PixelRect rect);
    [DllImport("user32.dll")] private static extern bool SetWindowPos(nint handle, nint after, int x, int y, int width, int height, uint flags);
}
