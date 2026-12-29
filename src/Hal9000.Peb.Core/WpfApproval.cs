using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 2b approval subsystem: a WPF dialog spawned on a dedicated Windows desktop.
/// <para>
/// Desktop isolation prevents other processes on the default desktop from injecting
/// keystrokes or reading the window's contents while the decision is pending.
/// The UI subprocess writes <c>APPROVED:{nonce}</c> or <c>DENIED:{nonce}</c> to its
/// stdout; Core reads that line and verifies the nonce before returning a signed
/// <see cref="ApprovedRequest"/>.
/// </para>
/// <para>
/// Phase 2c replaces <see cref="Process.Start"/> with
/// <c>WTSQueryUserToken / CreateProcessAsUser</c> via the Helper so the UI runs in
/// the interactive user's session even when Core is in Session 0.
/// </para>
/// </summary>
public sealed class WpfApproval : IApprovalGateway
{
    // ── Desktop access flags ─────────────────────────────────────────────────
    private const uint GENERIC_ALL         = 0x10000000;
    private const uint DESKTOP_SWITCHDESKTOP = 0x0100;
    private const uint DESKTOP_READOBJECTS   = 0x0001;

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateDesktopW(
        string lpszDesktop,
        IntPtr lpszDevice,
        IntPtr pDevmode,
        uint   dwFlags,
        uint   dwDesiredAccess,
        IntPtr lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr OpenInputDesktop(
        uint dwFlags,
        bool fInherit,
        uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SwitchDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetThreadDesktop(IntPtr hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseDesktop(IntPtr hDesktop);

    // ── Serialize concurrent requests so prompts never interleave. ───────────
    private static readonly SemaphoreSlim PromptLock = new(1, 1);

    private readonly IRequestSigner _signer;
    private readonly string         _approvalUiExe;

    public WpfApproval(IRequestSigner signer)
    {
        _signer        = signer;
        _approvalUiExe = LocateApprovalUiExe();
    }

    /// <summary>
    /// Show the WPF approval dialog (on a dedicated desktop) and return a signed
    /// <see cref="ApprovedRequest"/> on approval, or <see langword="null"/> on denial.
    /// </summary>
    public Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid,
        CancellationToken cancellationToken)
        // LongRunning → dedicated OS thread → SetThreadDesktop is thread-affine.
        => Task.Factory.StartNew(
               () => Prompt(descriptor, requestId, clientId, targetSessionId, targetUserSid),
               cancellationToken,
               TaskCreationOptions.LongRunning,
               TaskScheduler.Default);

    // ── Private implementation ───────────────────────────────────────────────

    private ApprovedRequest? Prompt(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid)
    {
        PromptLock.Wait();
        try
        {
            return ShowDialog(descriptor, requestId, clientId, targetSessionId, targetUserSid);
        }
        finally
        {
            PromptLock.Release();
        }
    }

    private ApprovedRequest? ShowDialog(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid)
    {
        string nonce           = Guid.NewGuid().ToString("N");
        string requestFilePath = Path.Combine(
            Path.GetTempPath(), $"peb-req-{requestId:N}.json");

        // ── Write the request data file for the UI subprocess. ───────────────
        var requestData = new
        {
            RequestId        = requestId.ToString("D"),
            ClientId         = clientId,
            Nonce            = nonce,
            Runner           = descriptor.Runner.ToString(),
            Executable       = descriptor.Executable,
            Arguments        = descriptor.Arguments,
            WorkingDirectory = descriptor.WorkingDirectory,
            TokenMode        = descriptor.TokenMode.ToString(),
            Reason           = descriptor.Reason,
            CommandHash      = descriptor.ComputeSha256(),
            RequestedAt      = DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz")
        };

        File.WriteAllText(requestFilePath,
            JsonSerializer.Serialize(requestData,
                new JsonSerializerOptions { WriteIndented = false }));

        try
        {
            return RunApprovalProcess(descriptor, requestId, clientId, targetSessionId,
                targetUserSid, nonce, requestFilePath);
        }
        finally
        {
            try { File.Delete(requestFilePath); } catch { /* best-effort cleanup */ }
        }
    }

    private ApprovedRequest? RunApprovalProcess(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid,
        string            nonce,
        string            requestFilePath)
    {
        // ── Create a dedicated desktop for the approval dialog. ──────────────
        string desktopName   = "PEB-Approve-" + requestId.ToString("N")[..8];
        IntPtr hOrigDesktop  = OpenInputDesktop(0, false,
                                   DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS);
        IntPtr hNewDesktop   = CreateDesktopW(desktopName,
                                   IntPtr.Zero, IntPtr.Zero,
                                   0, GENERIC_ALL, IntPtr.Zero);

        bool   separateDesktop = hNewDesktop != IntPtr.Zero && hNewDesktop != hOrigDesktop;

        if (!separateDesktop)
        {
            int err = Marshal.GetLastWin32Error();
            Console.WriteLine(
                $"[WpfApproval] CreateDesktopW failed (Win32={err}); " +
                $"dialog will appear on the current desktop.");
        }

        try
        {
            // Move this thread to the new desktop so the spawned process inherits it.
            // The ApprovalUi calls SwitchDesktop on itself from its Loaded event,
            // which is the signal the user sees.  Core switches back after reading
            // the decision.
            if (separateDesktop && !SetThreadDesktop(hNewDesktop))
            {
                int err = Marshal.GetLastWin32Error();
                Console.WriteLine(
                    $"[WpfApproval] SetThreadDesktop failed (Win32={err}); " +
                    $"dialog will appear on the current desktop.");
                separateDesktop = false;
            }

            var psi = new ProcessStartInfo
            {
                FileName              = _approvalUiExe,
                UseShellExecute       = false,
                RedirectStandardOutput = true,
                CreateNoWindow        = false   // WPF window must be visible
            };
            psi.ArgumentList.Add("--request-file");
            psi.ArgumentList.Add(requestFilePath);
            psi.ArgumentList.Add("--nonce");
            psi.ArgumentList.Add(nonce);

            using var process = Process.Start(psi)
                ?? throw new InvalidOperationException(
                       "Process.Start returned null for ApprovalUi.");

            // Block on stdout: ApprovalUi writes exactly one line then exits.
            string? decision = process.StandardOutput.ReadLine();
            process.WaitForExit(5_000);     // 5 s grace for WPF shutdown

            // Restore desktop as soon as the decision is in — minimises the
            // brief blank-desktop flash between dialog close and restore.
            if (separateDesktop)
            {
                SetThreadDesktop(hOrigDesktop);
                SwitchDesktop(hOrigDesktop);
            }

            // ── Nonce-verify the decision. ───────────────────────────────────
            if (decision == $"APPROVED:{nonce}")
            {
                Console.WriteLine($"[WpfApproval] Approved  req={requestId:D}  client={clientId}");
                return ApprovedRequest.CreateSigned(
                    requestId,
                    clientId,
                    targetSessionId,
                    targetUserSid,
                    descriptor,
                    nonce,
                    approver:      Environment.UserName,
                    approvedAtUtc: DateTimeOffset.UtcNow,
                    signer:        _signer);
            }

            if (decision is not null
                && decision.StartsWith("APPROVED:", StringComparison.Ordinal)
                && decision != $"APPROVED:{nonce}")
            {
                // Nonce mismatch — potential tampering or race condition.
                Console.WriteLine(
                    $"[WpfApproval] SECURITY ALERT: nonce mismatch! " +
                    $"expected=APPROVED:{nonce}  got={decision}  req={requestId:D}");
            }
            else
            {
                Console.WriteLine(
                    $"[WpfApproval] Denied  req={requestId:D}  " +
                    $"response='{decision ?? "(null)"}'");
            }

            return null;
        }
        finally
        {
            // Always restore thread desktop and close the dedicated desktop.
            if (separateDesktop)
            {
                SetThreadDesktop(hOrigDesktop);
                SwitchDesktop(hOrigDesktop);
            }
            if (hNewDesktop != IntPtr.Zero && hNewDesktop != hOrigDesktop)
                CloseDesktop(hNewDesktop);
            if (hOrigDesktop != IntPtr.Zero)
                CloseDesktop(hOrigDesktop);
        }
    }

    /// <summary>
    /// Locate <c>Hal9000.Peb.ApprovalUi.exe</c> relative to Core's own binary.
    /// Checks the adjacent directory first (publish / single-folder layout), then
    /// walks up from Core's bin dir to find the sibling project's bin dir in the
    /// standard dev-build tree.
    /// </summary>
    private static string LocateApprovalUiExe()
    {
        const string exeName = "Hal9000.Peb.ApprovalUi.exe";

        // 1. Adjacent to Core's exe (publish / post-build copy layout).
        string adjacent = Path.Combine(AppContext.BaseDirectory, exeName);
        if (File.Exists(adjacent)) return adjacent;

        // 2. Dev-build: Core's bin dir is …/src/Hal9000.Peb.Core/bin/{cfg}/{tfm}/
        //    Walk up 4 levels to reach …/src/, then enter the sibling project.
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 4 && dir?.Parent is not null; i++) dir = dir.Parent;

        if (dir is not null)
        {
            foreach (string cfg in new[] { "Release", "Debug" })
            {
                string candidate = Path.Combine(
                    dir.FullName,
                    "Hal9000.Peb.ApprovalUi", "bin", cfg, "net10.0-windows",
                    exeName);
                if (File.Exists(candidate)) return candidate;
            }
        }

        throw new FileNotFoundException(
            $"'{exeName}' not found adjacent to Core or in the dev-build tree. " +
            $"Run 'dotnet build HAL9000.PEB.sln' first.",
            adjacent);
    }
}
