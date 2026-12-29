using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Abstraction over the human-facing approval step.
/// <para>
/// Phase 2a: <see cref="ConsoleApproval"/> — blocking stdin prompt.
/// Phase 2b: <see cref="WpfApproval"/> — WPF dialog on a dedicated Windows desktop.
/// Phase 2c: same interface; the WPF process runs in the user's session via Helper.
/// </para>
/// <para>
/// Returning <see langword="null"/> means the human denied (or no decision was reached).
/// Returning a non-null <see cref="ApprovedRequest"/> means the human approved AND
/// the broker successfully signed a cryptographic commitment to what will execute.
/// </para>
/// </summary>
public interface IApprovalGateway
{
    Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid,
        CancellationToken cancellationToken);
}
