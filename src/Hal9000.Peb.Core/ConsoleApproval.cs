using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 2a approval subsystem: a blocking console prompt that shows the exact command descriptor
/// verbatim and waits for the interactive user to type "approve" or "deny".
/// <para>
/// Phase 2b replaces this with a WPF dialog on a secure/separate desktop. The interface contract
/// (returns a signed <see cref="ApprovedRequest"/> or <see langword="null"/>) is identical so the
/// pipeline does not need to change when the UI is swapped.
/// </para>
/// </summary>
public sealed class ConsoleApproval : IApprovalGateway
{
    // Serialize console prompts so concurrent connections don't interleave their dialogs.
    private static readonly SemaphoreSlim PromptLock = new(1, 1);

    private readonly IRequestSigner _signer;

    public ConsoleApproval(IRequestSigner signer) => _signer = signer;

    /// <summary>
    /// Display the approval dialog and await a human decision.
    /// Returns a signed <see cref="ApprovedRequest"/> on approval, or <see langword="null"/> on denial.
    /// </summary>
    public Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor,
        Guid requestId,
        string clientId,
        int targetSessionId,
        string targetUserSid,
        CancellationToken cancellationToken)
        => Task.Run(() => Prompt(descriptor, requestId, clientId, targetSessionId, targetUserSid), cancellationToken);

    private ApprovedRequest? Prompt(CommandDescriptor descriptor, Guid requestId, string clientId,
        int targetSessionId, string targetUserSid)
    {
        // Acquire the console lock synchronously (we're already on a thread-pool thread via Task.Run).
        PromptLock.Wait();
        try
        {
            return ShowPrompt(descriptor, requestId, clientId, targetSessionId, targetUserSid);
        }
        finally
        {
            PromptLock.Release();
        }
    }

    private ApprovedRequest? ShowPrompt(CommandDescriptor descriptor, Guid requestId, string clientId,
        int targetSessionId, string targetUserSid)
    {
        string nonce = Guid.NewGuid().ToString("N");
        string args = descriptor.Arguments.Count == 0
            ? "(none)"
            : string.Join(' ', descriptor.Arguments);

        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Yellow;
        Console.WriteLine("╔══════════════════════════════════════════════════════════════════════╗");
        Console.WriteLine("║  ▲  HAL9000 PEB — PRIVILEGED EXECUTION REQUEST                       ║");
        Console.WriteLine("╚══════════════════════════════════════════════════════════════════════╝");
        Console.ResetColor();
        Console.WriteLine($"  Request ID  : {requestId:D}");
        Console.WriteLine($"  Client      : {clientId}");
        Console.WriteLine($"  Reason      : {descriptor.Reason}");
        Console.WriteLine($"  Runner      : {descriptor.Runner}");
        Console.WriteLine($"  Executable  : {descriptor.Executable}");
        Console.WriteLine($"  Arguments   : {args}");
        Console.WriteLine($"  Working dir : {descriptor.WorkingDirectory}");
        Console.WriteLine($"  Token mode  : {descriptor.TokenMode}");
        Console.WriteLine($"  Command hash: {descriptor.ComputeSha256()}");
        Console.WriteLine($"  Time        : {DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}");
        Console.WriteLine();
        Console.ForegroundColor = ConsoleColor.Red;
        Console.Write("  Type 'approve' to execute, 'deny' to reject (focus: DENY): ");
        Console.ResetColor();

        string? input;
        try
        {
            input = Console.ReadLine()?.Trim().ToLowerInvariant();
        }
        catch
        {
            input = null;
        }

        if (input != "approve")
        {
            Console.ForegroundColor = ConsoleColor.Red;
            Console.WriteLine("  → DENIED.");
            Console.ResetColor();
            Console.WriteLine();
            return null;
        }

        Console.ForegroundColor = ConsoleColor.Green;
        Console.WriteLine("  → APPROVED. Executing…");
        Console.ResetColor();
        Console.WriteLine();

        return ApprovedRequest.CreateSigned(
            requestId,
            clientId,
            targetSessionId,
            targetUserSid,
            descriptor,
            nonce,
            approver: Environment.UserName,
            approvedAtUtc: DateTimeOffset.UtcNow,
            signer: _signer);
    }
}
