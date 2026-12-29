using System.Text.Json;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 2c approval subsystem: delegates the WPF approval dialog to the Helper (LocalSystem) so
/// the UI is projected into the interactive user's session via WTSQueryUserToken +
/// CreateProcessAsUserW. Core never holds an elevated token.
/// <para>
/// Implements <see cref="IApprovalGateway"/>. The flow is:
/// <list type="number">
///   <item>Generate a one-time <c>nonce</c>.</item>
///   <item>Serialise <paramref name="descriptor"/> into a JSON payload (opaque to the Helper).</item>
///   <item>Send <see cref="LaunchApprovalUiCommand"/> to the Helper.</item>
///   <item>Verify <see cref="HelperResult.Decision"/> contains the exact expected nonce.</item>
///   <item>On approval: sign and return the immutable <see cref="ApprovedRequest"/>.</item>
/// </list>
/// </para>
/// </summary>
internal sealed class HelperApproval : IApprovalGateway
{
    private readonly HelperClient  _helper;
    private readonly IRequestSigner _signer;

    internal HelperApproval(HelperClient helper, IRequestSigner signer)
    {
        _helper = helper;
        _signer  = signer;
    }

    public async Task<ApprovedRequest?> RequestAsync(
        CommandDescriptor descriptor,
        Guid              requestId,
        string            clientId,
        int               targetSessionId,
        string            targetUserSid,
        CancellationToken cancellationToken)
    {
        string nonce = Guid.NewGuid().ToString("N");
        // Phase 6 correlation ID: minted here (not left to ApprovedRequest.CreateSigned's default)
        // so the SAME value appears in the Helper's and ApprovalUi's log lines via
        // LaunchApprovalUiCommand.ApprovalId below, before we even know whether the human will
        // approve — "trace the request across Core, Helper, Approval UI" needs one ID that
        // exists for the whole attempt, not just the successful tail end of it.
        Guid approvalId = Guid.NewGuid();

        // ── Build the descriptor payload ─────────────────────────────────────
        // This is the same JSON that WpfApproval writes directly to a temp file.
        // The Helper writes it to a temp file and hands it to the UI subprocess unchanged.
        string descriptorPayload = JsonSerializer.Serialize(new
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
        });

        var cmd = new LaunchApprovalUiCommand
        {
            RequestId        = requestId,
            Nonce            = nonce,
            DescriptorPayload = descriptorPayload,
            SecureDesktop    = true,
            TargetSessionId  = targetSessionId,
            ExpectedUserSid  = targetUserSid,
            ApprovalId       = approvalId
        };

        HelperResult result = await _helper
            .SendCommandAsync(cmd, null, cancellationToken).ConfigureAwait(false);

        // ── Nonce-verify the decision ────────────────────────────────────────
        if (IsApprovedDecision(result, nonce, targetSessionId, targetUserSid))
        {
            Console.WriteLine(
                $"[HelperApproval] Approved  req={requestId:D} approvalId={approvalId:D}  client={clientId}");
            return ApprovedRequest.CreateSigned(
                requestId,
                clientId,
                targetSessionId,
                targetUserSid,
                descriptor,
                nonce,
                approver:      targetUserSid,
                approvedAtUtc: DateTimeOffset.UtcNow,
                signer:        _signer) with { ApprovalId = approvalId };
        }

        Console.WriteLine($"[HelperApproval] Owner denied req={requestId:D} approvalId={approvalId:D}");

        return null;
    }

    internal static bool IsApprovedDecision(HelperResult result, string nonce, int sessionId, string userSid)
    {
        if (!result.Success || result.SessionId != sessionId
            || !string.Equals(result.UserSid, userSid, StringComparison.OrdinalIgnoreCase))
            throw new ApprovalUiUnavailableException("Approval UI failed or returned mismatched session evidence.");
        if (result.Decision == $"APPROVED:{nonce}") return true;
        if (result.Decision == $"DENIED:{nonce}") return false;
        throw new ApprovalUiUnavailableException("Approval UI returned no valid nonce-bound decision.");
    }
}
