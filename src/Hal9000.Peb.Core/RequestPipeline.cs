using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// The one-directional request pipeline (review #5, design §7.1). Implements:
/// Receive → Authenticate/validate → Rate-limit (Phase 6) → Build immutable descriptor + SHA-256 →
///   [Preview?] → Wait for a displayable session (Phase 6) → Request Approval →
///   ApprovedRequest (signed) → Dispatch → Stream → Audit.
/// <para>
/// Nothing in this class can auto-approve. Only the <see cref="IApprovalGateway"/> implementation
/// produces a signed <see cref="ApprovedRequest"/>, and only <see cref="Dispatch"/> acts on one.
/// </para>
/// </summary>
public sealed class RequestPipeline
{
    private readonly IAuditSink _audit;
    private readonly IReadOnlyList<string> _grantedCapabilities;
    private readonly IApprovalGateway _approval;
    private readonly Dispatch _dispatch;
    private readonly IApprovalQueueGate _queueGate;
    private readonly IRateLimiter? _rateLimiter;
    private readonly int? _clientSessionId;
    private readonly string? _clientUserSid;

    public RequestPipeline(
        IAuditSink            audit,
        IReadOnlyList<string> grantedCapabilities,
        IApprovalGateway      approval,
        Dispatch              dispatch,
        IApprovalQueueGate?   queueGate = null,
        IRateLimiter?         rateLimiter = null,
        int?                  clientSessionId = null,
        string?               clientUserSid = null)
    {
        _audit = audit;
        _grantedCapabilities = grantedCapabilities;
        _approval = approval;
        _dispatch = dispatch;
        // Defaulting to a bypass gate (rather than making the parameter required) keeps every
        // pre-Phase-6 call site — including the whole existing test suite — compiling unchanged.
        // Production wiring (CoreHostedService) always supplies a real SessionQueueGate.
        _queueGate = queueGate ?? new AlwaysReadyQueueGate();
        _rateLimiter = rateLimiter;
        _clientSessionId = clientSessionId;
        _clientUserSid = clientUserSid;
    }

    /// <param name="onIntermediateMessage">
    /// Phase 6: optional callback for non-terminal wire messages sent while a request is still in
    /// flight — currently just <see cref="QueuedMessage"/>. <see langword="null"/> is fine; a
    /// caller that doesn't supply one simply doesn't get the queued notice (the eventual terminal
    /// message is unaffected either way).
    /// </param>
    public async Task<PebMessage> ProcessAsync(
        ExecRequest request,
        ClientRegistration client,
        IOutputSink sink,
        CancellationToken cancellationToken,
        Func<PebMessage, CancellationToken, Task>? onIntermediateMessage = null)
    {
        // (1) Rate limiting (Phase 6) — cheapest possible rejection, before any audit write or
        // capability check, so a flooding/broken client costs the broker as little as possible.
        if (_rateLimiter is not null)
        {
            RateLimitDecision decision = _rateLimiter.CheckAndRecord(
                request.ClientId, _clientUserSid, request.Executable, DateTimeOffset.UtcNow);

            if (!decision.Allowed)
            {
                _audit.Write(AuditEventType.Denied, request, client, $"rate_limited: {decision.Reason}",
                    clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
                return new DeniedMessage
                {
                    RequestId = request.RequestId,
                    Reason    = DenialReason.RateLimited,
                    Detail    = decision.Reason
                };
            }
        }

        // (2) Authenticate / validate: mandatory justification (review #4).
        if (string.IsNullOrWhiteSpace(request.Reason))
        {
            _audit.Write(AuditEventType.Denied, request, client, "missing_reason",
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.MissingReason,
                Detail    = "A justification (reason) is mandatory."
            };
        }

        // Capability gate from the negotiated set (review #8).
        string requiredCapability = CapabilityFor(request.Runner);
        if (!_grantedCapabilities.Contains(requiredCapability, StringComparer.OrdinalIgnoreCase))
        {
            _audit.Write(AuditEventType.Denied, request, client, "capability_not_negotiated",
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.NotNegotiated,
                Detail    = $"Capability '{requiredCapability}' was not negotiated for this connection."
            };
        }

        if (request.Preview && !_grantedCapabilities.Contains(PebCapabilities.Preview, StringComparer.OrdinalIgnoreCase))
        {
            _audit.Write(AuditEventType.Denied, request, client, "preview_not_negotiated",
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.NotNegotiated,
                Detail    = "Preview was not negotiated for this connection."
            };
        }

        // (3) Build the immutable descriptor and its fingerprint (review #3).
        var descriptor = request.ToDescriptor();
        if (!descriptor.IsValid(out string? error))
        {
            _audit.Write(AuditEventType.Denied, request, client, error ?? "invalid_descriptor",
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.Error,
                Detail    = error
            };
        }
        string commandHash = descriptor.ComputeSha256();

        // (4) Preview short-circuits before ANY session check/approval/execution (review #6).
        // Preview never touches a human or a desktop, so it is exempt from session gating —
        // there is nothing to display.
        if (request.Preview)
        {
            string auditId = _audit.Write(AuditEventType.Preview, request, client, "preview", commandHash,
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new PreviewResponse
            {
                RequestId   = request.RequestId,
                WouldExecute = Render(descriptor),
                CommandHash = commandHash,
                AuditId     = auditId
            };
        }

        _audit.Write(AuditEventType.Request, request, client, "awaiting_approval", commandHash,
            clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);

        // Production requests are bound to the authenticated named-pipe client's session and SID.
        // Never fall back to whichever console/RDP session happens to be active later.
        if (_clientSessionId is not int targetSessionId || targetSessionId <= 0
            || string.IsNullOrWhiteSpace(_clientUserSid))
        {
            _audit.Write(AuditEventType.Denied, request, client, "authenticated_session_identity_unavailable",
                commandHash, clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason = DenialReason.AuthFailed,
                Detail = "The broker could not bind this request to an authenticated interactive session and user SID."
            };
        }

        // (5) Phase 6: block here — not fail here — until a session exists that can actually
        // display the approval UI. Locked, disconnected, headless, or logged-off all queue;
        // none of them deny. See IApprovalQueueGate for the "why polling, not push events" note.
        Task OnQueued(InteractiveSessionInfo queuedInfo, CancellationToken ct)
        {
            _audit.Write(AuditEventType.Request, request, client,
                $"queued_awaiting_session: {queuedInfo.UnavailableReason}", commandHash,
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);

            if (onIntermediateMessage is null) return Task.CompletedTask;

            return onIntermediateMessage(new QueuedMessage
            {
                RequestId    = request.RequestId,
                Availability = queuedInfo.Availability,
                Reason       = queuedInfo.UnavailableReason ?? queuedInfo.Availability.ToString(),
                QueuedAtUtc  = DateTimeOffset.UtcNow
            }, ct);
        }

        InteractiveSessionInfo? sessionInfo = await _queueGate
            .WaitForDisplayableSessionAsync(
                request.RequestId, request.ClientId, targetSessionId, _clientUserSid,
                cancellationToken, OnQueued)
            .ConfigureAwait(false);

        if (sessionInfo is null)
        {
            _audit.Write(AuditEventType.Denied, request, client, "session_unavailable_timeout", commandHash,
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.SessionUnavailable,
                Detail    = "No interactive, unlocked session capable of displaying the approval UI " +
                            "became available within the configured queue wait. The request was NOT " +
                            "denied by a human — nobody ever saw it."
            };
        }

        // (6) Request human approval. Produces a signed, immutable ApprovedRequest or null.
        ApprovedRequest? approved;
        try
        {
            approved = await _approval.RequestAsync(
                descriptor, request.RequestId, request.ClientId, targetSessionId, _clientUserSid,
                cancellationToken).ConfigureAwait(false);
        }
        catch (ApprovalUiUnavailableException)
        {
            _audit.Write(AuditEventType.Denied, request, client, "approval_ui_failed_no_human_decision", commandHash,
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason = DenialReason.Error,
                Detail = "The approval interface failed. No valid owner decision was received; nothing was executed."
            };
        }

        if (approved is null)
        {
            _audit.Write(AuditEventType.Denied, request, client, "user_denied", commandHash,
                clientSessionId: _clientSessionId, clientUserSid: _clientUserSid);
            return new DeniedMessage
            {
                RequestId = request.RequestId,
                Reason    = DenialReason.UserDenied,
                Detail    = "The interactive user denied the request."
            };
        }

        // (7) Dispatch: verifies signature + hash, selects executor, streams output, audits.
        return await _dispatch.ExecuteAsync(
            approved, request, client, sink, cancellationToken, _clientSessionId, _clientUserSid)
            .ConfigureAwait(false);
    }

    private static string CapabilityFor(RunnerKind runner) => runner switch
    {
        RunnerKind.PowerShell or RunnerKind.WindowsPowerShell => PebCapabilities.PowerShell,
        RunnerKind.Cmd => PebCapabilities.Cmd,
        _ => PebCapabilities.Native
    };

    private static string Render(CommandDescriptor descriptor)
    {
        string args = descriptor.Arguments.Count == 0
            ? string.Empty
            : " " + string.Join(' ', descriptor.Arguments);
        return $"{descriptor.Executable}{args}";
    }
}
