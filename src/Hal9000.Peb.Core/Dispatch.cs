using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// The Dispatch stage (design §7.1 / review #5): the ONLY code that may invoke an executor.
/// <para>
/// Dispatch receives an <see cref="ApprovedRequest"/> that was produced by the Approval stage.
/// It must verify both the cryptographic signature and the descriptor hash before running anything.
/// Approval ≠ execution: if verification fails, the request is denied and audited even though a
/// human said "approve" — because the signed artifact is the authority, not the in-memory flow.
/// </para>
/// </summary>
public sealed class Dispatch
{
    // 16 MB default output cap — configurable in Phase 3.
    private const long DefaultMaxOutputBytes = 16 * 1024 * 1024;

    private readonly IRequestVerifier _verifier;
    private readonly IReadOnlyList<IExecutor> _executors;
    private readonly IAuditSink _audit;

    public Dispatch(IRequestVerifier verifier, IReadOnlyList<IExecutor> executors, IAuditSink audit)
    {
        _verifier  = verifier;
        _executors = executors;
        _audit     = audit;
    }

    /// <summary>
    /// Verify the approved request, select an executor, run it, stream output, and return the
    /// terminal <see cref="PebMessage"/> (<see cref="ResultMessage"/> or <see cref="DeniedMessage"/>).
    /// </summary>
    public async Task<PebMessage> ExecuteAsync(
        ApprovedRequest approved,
        ExecRequest originalRequest,
        ClientRegistration client,
        IOutputSink sink,
        CancellationToken cancellationToken,
        int? clientSessionId = null,
        string? clientUserSid = null)
    {
        // ── Dispatch rule #1: verify signature + hash. Even though a human approved,
        //    we trust the signed artifact, not the calling context. ──────────────────
        if (!approved.IsTrustworthy(_verifier))
        {
            string auditId1 = _audit.WriteExecution(
                AuditEventType.Denied, approved, originalRequest, client,
                "signature_or_hash_invalid",
                clientSessionId: clientSessionId, clientUserSid: clientUserSid);
            return new DeniedMessage
            {
                RequestId = approved.RequestId,
                Reason = DenialReason.SignatureInvalid,
                Detail = $"ApprovedRequest signature or hash verification failed. AuditId={auditId1}"
            };
        }

        // ── Select executor by runner kind. ───────────────────────────────────────
        IExecutor? executor = null;
        foreach (var e in _executors)
        {
            if (e.CanHandle(approved))
            {
                executor = e;
                break;
            }
        }

        if (executor is null)
        {
            string auditId2 = _audit.WriteExecution(
                AuditEventType.Denied, approved, originalRequest, client,
                $"no_executor_for_{approved.Descriptor.Runner}",
                clientSessionId: clientSessionId, clientUserSid: clientUserSid);
            return new DeniedMessage
            {
                RequestId = approved.RequestId,
                Reason = DenialReason.Error,
                Detail = $"No executor registered for runner '{approved.Descriptor.Runner}'. AuditId={auditId2}"
            };
        }

        // ── Build execution environment. ──────────────────────────────────────────
        var environment = new ExecutionEnvironment
        {
            TokenMode        = approved.Descriptor.TokenMode,
            WorkingDirectory = approved.Descriptor.WorkingDirectory,
            TimeoutSeconds   = originalRequest.TimeoutSeconds,
            MaxOutputBytes   = DefaultMaxOutputBytes,
            TargetSessionId  = approved.TargetSessionId,
            ExpectedUserSid  = approved.TargetUserSid
        };

        // ── Audit: approved and about to execute. ─────────────────────────────────
        _audit.WriteExecution(AuditEventType.Approved, approved, originalRequest, client, "approved",
            clientSessionId: clientSessionId, clientUserSid: clientUserSid);

        // ── Wrap the wire sink so we also capture output for the audit transcript. ─
        var buffer = new BufferingOutputSink(sink);

        // ── Execute. ──────────────────────────────────────────────────────────────
        ExecutionResult result;
        try
        {
            result = await executor.ExecuteAsync(approved, environment, buffer, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            string auditId3 = _audit.WriteExecution(
                AuditEventType.Error, approved, originalRequest, client,
                $"executor_exception: {ex.GetType().Name}: {ex.Message}",
                clientSessionId: clientSessionId, clientUserSid: clientUserSid);
            return new DeniedMessage
            {
                RequestId = approved.RequestId,
                Reason = DenialReason.Error,
                Detail = $"Execution threw an exception: {ex.Message}. AuditId={auditId3}"
            };
        }

        // ── Audit: execution completed with transcript. ───────────────────────────
        string completedAuditId = _audit.WriteExecutionCompleted(
            approved, originalRequest, client, result,
            buffer.StdoutText, buffer.StderrText,
            result.OutputTruncated || buffer.AuditBufferTruncated);

        return new ResultMessage
        {
            RequestId    = approved.RequestId,
            Approved     = true,
            CommandHash  = approved.DescriptorHash,
            ApprovedAtUtc = approved.ApprovedAtUtc,
            ExecutedAtUtc = result.StartedAtUtc,
            ExitCode     = result.ExitCode,
            DurationMs   = (long)result.Duration.TotalMilliseconds,
            Truncated    = result.OutputTruncated || buffer.AuditBufferTruncated,
            AuditId      = completedAuditId
        };
    }
}
