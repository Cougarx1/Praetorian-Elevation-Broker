using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Hal9000.Peb.Desktop;

/// <summary>Start the entire UI process on its private desktop, including WPF render threads.</summary>
internal static class PrivateDesktop
{
    internal static int Run(string? prefix, Func<int> runApplication)
    {
        if (prefix is null) return runApplication(); // Existing development-only caller.
        GetStartupInfoW(out NativeStartupInfo startup);
        // GetStartupInfo returns borrowed pointers owned by Windows, not allocated
        // output strings for the interop marshaler to free.
        string? initialDesktop = Marshal.PtrToStringUni(startup.Desktop);
        if (IsPrivateStartupDesktop(initialDesktop, prefix))
        {
            string expected = initialDesktop!["winsta0\\".Length..];
            if (!string.Equals(DesktopName(GetThreadDesktop(GetCurrentThreadId())), expected, StringComparison.Ordinal))
                throw new InvalidOperationException("SECURE_DESKTOP_IDENTITY_MISMATCH");
            return runApplication();
        }

        IntPtr original = OpenInputDesktop(0, false, 0x0101);
        if (original == IntPtr.Zero) throw NativeError("SECURE_DESKTOP_OPEN_FAILED");
        IntPtr desktop = IntPtr.Zero;
        try
        {
            string name = prefix + Guid.NewGuid().ToString("N");
            desktop = CreateDesktopW(name, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero);
            if (desktop == IntPtr.Zero) throw NativeError("SECURE_DESKTOP_CREATE_FAILED");
            // No SetThreadDesktop: switching only the UI thread leaves WPF's rendering
            // threads on Default and produces a blank window, even with software rendering.
            return StartSameExecutable("winsta0\\" + name);
        }
        finally
        {
            SwitchDesktop(original);
            CloseDesktop(original);
            if (desktop != IntPtr.Zero) CloseDesktop(desktop);
        }
    }

    internal static bool IsPrivateStartupDesktop(string? desktop, string prefix)
    {
        string start = "winsta0\\" + prefix;
        return desktop is not null && desktop.StartsWith(start, StringComparison.Ordinal)
            && Guid.TryParseExact(desktop[start.Length..], "N", out _);
    }

    private static int StartSameExecutable(string desktopName)
    {
        string exe = Environment.ProcessPath ?? throw new InvalidOperationException("Missing executable path.");
        if (!string.Equals(Path.GetFileNameWithoutExtension(exe), Assembly.GetEntryAssembly()?.GetName().Name,
                StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Private desktop requires the application executable, not a generic host.");

        IntPtr[] handles = new IntPtr[3];
        IntPtr attributes = IntPtr.Zero, handleList = IntPtr.Zero;
        bool attributesInitialized = false;
        ProcessInfo process = default;
        try
        {
            for (int i = 0; i < handles.Length; i++)
                handles[i] = DuplicateStandardHandle(-10 - i, i == 0);
            IntPtr size = IntPtr.Zero;
            _ = InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            if (size == IntPtr.Zero) throw NativeError("SECURE_DESKTOP_HANDLE_LIST_SIZE_FAILED");
            attributes = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(attributes, 1, 0, ref size))
                throw NativeError("SECURE_DESKTOP_HANDLE_LIST_INIT_FAILED");
            attributesInitialized = true;
            handleList = Marshal.AllocHGlobal(IntPtr.Size * handles.Length);
            Marshal.Copy(handles, 0, handleList, handles.Length);
            if (!UpdateProcThreadAttribute(attributes, 0, new IntPtr(0x20002), handleList,
                    new IntPtr(IntPtr.Size * handles.Length), IntPtr.Zero, IntPtr.Zero))
                throw NativeError("SECURE_DESKTOP_HANDLE_LIST_FAILED");

            var info = new StartupInfoEx
            {
                Startup = new StartupInfo
                {
                    Size = Marshal.SizeOf<StartupInfoEx>(), Desktop = desktopName, Flags = 0x100,
                    Input = handles[0], Output = handles[1], Error = handles[2]
                },
                Attributes = attributes
            };
            var command = new StringBuilder(string.Join(" ",
                new[] { exe }.Concat(Environment.GetCommandLineArgs().Skip(1)).Select(QuoteArgument)));
            // Same token and session. Only stdin/stdout/stderr are inherited; no new IPC or credentials.
            if (!CreateProcessW(exe, command, IntPtr.Zero, IntPtr.Zero, true, 0x08080000,
                    IntPtr.Zero, null, ref info, out process))
                throw NativeError("SECURE_DESKTOP_PROCESS_START_FAILED");
            if (WaitForSingleObject(process.Process, uint.MaxValue) != 0)
                throw NativeError("SECURE_DESKTOP_PROCESS_WAIT_FAILED");
            if (!GetExitCodeProcess(process.Process, out uint code))
                throw NativeError("SECURE_DESKTOP_PROCESS_RESULT_FAILED");
            return unchecked((int)code);
        }
        finally
        {
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
            if (process.Process != IntPtr.Zero) CloseHandle(process.Process);
            foreach (IntPtr handle in handles) if (handle != IntPtr.Zero) CloseHandle(handle);
            if (attributesInitialized) DeleteProcThreadAttributeList(attributes);
            if (attributes != IntPtr.Zero) Marshal.FreeHGlobal(attributes);
            if (handleList != IntPtr.Zero) Marshal.FreeHGlobal(handleList);
        }
    }

    private static IntPtr DuplicateStandardHandle(int id, bool input)
    {
        IntPtr source = GetStdHandle(id);
        if (source != IntPtr.Zero && source != new IntPtr(-1))
        {
            IntPtr current = GetCurrentProcess();
            if (!DuplicateHandle(current, source, current, out IntPtr duplicate, 0, true, 2))
                throw NativeError("SECURE_DESKTOP_STD_HANDLE_FAILED");
            return duplicate;
        }
        var security = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Inherit = true };
        IntPtr nul = CreateFileW("NUL", input ? 0x80000000u : 0x40000000u, 3, ref security, 3, 0x80, IntPtr.Zero);
        if (nul == new IntPtr(-1)) throw NativeError("SECURE_DESKTOP_NUL_HANDLE_FAILED");
        return nul;
    }

    internal static string QuoteArgument(string value)
    {
        var result = new StringBuilder("\"");
        int slashes = 0;
        foreach (char c in value)
        {
            if (c == '\\') { slashes++; continue; }
            result.Append('\\', c == '"' ? slashes * 2 + 1 : slashes);
            result.Append(c);
            slashes = 0;
        }
        return result.Append('\\', slashes * 2).Append('"').ToString();
    }

    internal static void SwitchCurrent()
    {
        IntPtr current = GetThreadDesktop(GetCurrentThreadId());
        if (current == IntPtr.Zero || !SwitchDesktop(current))
            throw NativeError("SECURE_DESKTOP_SWITCH_FAILED");
    }

    private static string DesktopName(IntPtr desktop)
    {
        var name = new StringBuilder(256);
        if (desktop == IntPtr.Zero || !GetUserObjectInformationW(desktop, 2, name, name.Capacity * 2, out _))
            throw NativeError("SECURE_DESKTOP_NAME_FAILED");
        return name.ToString();
    }

    private static Win32Exception NativeError(string message) => new(Marshal.GetLastWin32Error(), message);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int Size;
        public string? Reserved, Desktop, Title;
        public int X, Y, Width, Height, XChars, YChars, Fill;
        public uint Flags;
        public short Show, ReservedSize;
        public IntPtr ReservedPointer, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx { public StartupInfo Startup; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeStartupInfo
    {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public int X, Y, Width, Height, XChars, YChars, Fill;
        public uint Flags;
        public short Show, ReservedSize;
        public IntPtr ReservedPointer, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo { public IntPtr Process, Thread; public uint ProcessId, ThreadId; }
    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string? directory,
        ref StartupInfoEx startup, out ProcessInfo process);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern void GetStartupInfoW(out NativeStartupInfo startup);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
        IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);
    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int id);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr sourceProcess, IntPtr source, IntPtr targetProcess,
        out IntPtr target, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string file, uint access, uint share, ref SecurityAttributes security,
        uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(string name, IntPtr device, IntPtr devMode,
        uint flags, uint desiredAccess, IntPtr securityAttributes);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint desiredAccess);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr desktop);
    [DllImport("user32.dll")]
    private static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll")]
    private static extern IntPtr GetThreadDesktop(uint threadId);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetUserObjectInformationW(IntPtr handle, int index, StringBuilder value, int size, out int needed);
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
}
