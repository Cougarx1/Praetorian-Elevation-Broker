using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 6: the precondition gate in front of every approval attempt. Decouples "is a session
/// available to even show the UI" (this class) from "what did the human decide"
/// (<see cref="IApprovalGateway"/>) — they are different questions with different failure modes,
/// and design instruction is explicit that the first one must never be answered by silently
/// approving or by failing immediately: "no silent approval, no immediate failure just because the
/// screen is locked."
/// <para>
/// Session-change detection is polling-based (design allows this — "where practical"; see
/// <c>PHASE6-HANDOFF.md</c> for why true push notifications via
/// <c>WTSRegisterSessionNotification</c> were not used: that API delivers session-change events
/// through the WINDOW MESSAGE QUEUE of a window the subscribing process owns, which would require
/// hosting a hidden message-pump window inside a Windows Service — a meaningfully larger and
/// riskier change than a short poll loop for the gain of a few seconds' latency). Worst-case
/// latency between "the workstation unlocks" and "the queued request notices" is one poll
/// interval.
/// </para>
/// </summary>
public interface IApprovalQueueGate
{
    /// <summary>
    /// Blocks until <see cref="InteractiveSessionInfo.CanDisplayUi"/> is <see langword="true"/>,
    /// or the configured maximum wait elapses. Returns the qualifying
    /// <see cref="InteractiveSessionInfo"/> on success, or <see langword="null"/> if the wait
    /// timed out (the caller must treat this as a distinct, honestly-labeled outcome — see
    /// <c>DenialReason.SessionUnavailable</c> — never as a user denial).
    /// </summary>
    /// <param name="onQueued">
    /// Invoked at most once, the first time this call determines it must actually wait (i.e. the
    /// session was NOT already displayable). Lets the caller notify a connected client
    /// (<see cref="Hal9000.Peb.Contracts.Wire.QueuedMessage"/>) without the gate needing to know
    /// anything about the wire protocol. Never invoked if the session is already displayable.
    /// </param>
    Task<InteractiveSessionInfo?> WaitForDisplayableSessionAsync(
        Guid requestId, string clientId, int targetSessionId, string expectedUserSid,
        CancellationToken cancellationToken,
        Func<InteractiveSessionInfo, CancellationToken, Task>? onQueued = null);

    /// <summary>Number of requests currently blocked in this gate — surfaced by diagnostics.</summary>
    int QueueLength { get; }
}

/// <summary>Real implementation: polls <see cref="ISessionInfoProvider"/> until it reports
/// <see cref="InteractiveSessionInfo.CanDisplayUi"/>, or gives up after <see cref="_maxWait"/>.</summary>
public sealed class SessionQueueGate : IApprovalQueueGate
{
    private readonly ISessionInfoProvider _sessionProvider;
    private readonly TimeSpan _pollInterval;
    private readonly TimeSpan _maxWait;
    private int _queueLength;

    public int QueueLength => Volatile.Read(ref _queueLength);

    public SessionQueueGate(ISessionInfoProvider sessionProvider, TimeSpan pollInterval, TimeSpan maxWait)
    {
        _sessionProvider = sessionProvider;
        _pollInterval    = pollInterval;
        _maxWait         = maxWait;
    }

    public async Task<InteractiveSessionInfo?> WaitForDisplayableSessionAsync(
        Guid requestId, string clientId, int targetSessionId, string expectedUserSid,
        CancellationToken cancellationToken,
        Func<InteractiveSessionInfo, CancellationToken, Task>? onQueued = null)
    {
        Interlocked.Increment(ref _queueLength);
        try
        {
            DateTimeOffset deadline = DateTimeOffset.UtcNow + _maxWait;
            InteractiveSessionInfo info = await _sessionProvider
                .GetSessionInfoAsync(targetSessionId, expectedUserSid, cancellationToken).ConfigureAwait(false);

            bool loggedQueued = false;
            InteractiveSessionAvailability? lastLoggedAvailability = null;

            while (!info.CanDisplayUi)
            {
                if (DateTimeOffset.UtcNow >= deadline)
                {
                    Console.Error.WriteLine(
                        $"[approval-queue] req={requestId:D} client={clientId} — gave up after " +
                        $"{_maxWait.TotalMinutes:F0} min waiting for a display-capable session. " +
                        $"Last reason: {info.UnavailableReason}");
                    return null;
                }

                if (!loggedQueued || lastLoggedAvailability != info.Availability)
                {
                    Console.WriteLine(
                        $"[approval-queue] req={requestId:D} client={clientId} queued " +
                        $"(availability={info.Availability}): {info.UnavailableReason}");

                    if (!loggedQueued && onQueued is not null)
                    {
                        // Fire-and-forget-ish, but awaited so a slow client write can't pile up
                        // concurrent notifications; a single failed write here should not abort
                        // the wait itself — the terminal message is what actually matters.
                        try { await onQueued(info, cancellationToken).ConfigureAwait(false); }
                        catch (Exception ex) when (ex is not OperationCanceledException)
                        {
                            Console.Error.WriteLine(
                                $"[approval-queue] req={requestId:D} — onQueued notification failed: {ex.Message}");
                        }
                    }

                    loggedQueued = true;
                    lastLoggedAvailability = info.Availability;
                }

                await Task.Delay(_pollInterval, cancellationToken).ConfigureAwait(false);

                info = await _sessionProvider
                    .GetSessionInfoAsync(targetSessionId, expectedUserSid, cancellationToken).ConfigureAwait(false);
            }

            if (loggedQueued)
            {
                Console.WriteLine(
                    $"[approval-queue] req={requestId:D} client={clientId} — session now available " +
                    $"(availability={info.Availability}, sessionId={info.SessionId}) — proceeding to approval.");
            }

            return info;
        }
        finally
        {
            Interlocked.Decrement(ref _queueLength);
        }
    }
}

/// <summary>
/// Bypass gate: always reports the session as displayable without checking anything. Not used in
/// normal operation — exists so an operator can explicitly opt OUT of session gating (e.g. a
/// diagnostic/test build) without special-casing <see cref="RequestPipeline"/> itself. Using this
/// in production defeats the entire Phase 6 locked-screen protection and should never be the
/// default.
/// </summary>
public sealed class AlwaysReadyQueueGate : IApprovalQueueGate
{
    public int QueueLength => 0;

    public Task<InteractiveSessionInfo?> WaitForDisplayableSessionAsync(
        Guid requestId, string clientId, int targetSessionId, string expectedUserSid,
        CancellationToken cancellationToken,
        Func<InteractiveSessionInfo, CancellationToken, Task>? onQueued = null)
        => Task.FromResult<InteractiveSessionInfo?>(new InteractiveSessionInfo
        {
            CanDisplayUi = true,
            SessionId = targetSessionId,
            Availability = InteractiveSessionAvailability.ActiveUnlocked,
            IsLoggedIn = true, IsActive = true, IsUnlocked = true
        });
}
