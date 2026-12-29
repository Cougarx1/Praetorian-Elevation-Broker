using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Phase 6 design §14 targets exercised at the <see cref="RequestPipeline"/> integration level
/// (as opposed to <see cref="ApprovalQueueGateTests"/>, which tests <c>SessionQueueGate</c> in
/// isolation): "the Approval UI must not be launched merely because a session exists," queued
/// requests time out to <see cref="DenialReason.SessionUnavailable"/> — never
/// <see cref="DenialReason.UserDenied"/> — and preview requests are exempt from session gating
/// entirely (there is no UI to show for a preview).
/// </summary>
public sealed class RequestPipelineSessionGatingTests
{
    private static Dispatch NoOpDispatch(InMemoryAuditSink audit) =>
        new(DevSigner.Create(), Array.Empty<IExecutor>(), audit);

    [Fact]
    public async Task ProcessAsync_QueueGateTimesOut_ReturnsSessionUnavailable_NotUserDenied()
    {
        var audit = new InMemoryAuditSink();
        var queueGate = new FakeApprovalQueueGate { ResultToReturn = null };   // simulates a timeout
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], new ThrowingApprovalGateway(), NoOpDispatch(audit),
            queueGate: queueGate, clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.SessionUnavailable, denied.Reason);
        Assert.Equal(1, queueGate.CallCount);
    }

    [Fact]
    public async Task ProcessAsync_QueueGateSucceeds_ProceedsToApproval_AndDispatch()
    {
        using var signer = DevSigner.Create();
        var audit = new InMemoryAuditSink();
        var descriptor = TestFakes.Descriptor();
        var approvedRequest = ApprovedRequest.CreateSigned(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", descriptor, "nonce", "WORKSTATION\\approver",
            DateTimeOffset.UtcNow, signer);
        var approval = new RecordingApprovalGateway { ResultToReturn = approvedRequest };
        var executor = new FakeExecutor(descriptor.Runner);
        var dispatch = new Dispatch(signer, [executor], audit);
        var queueGate = new FakeApprovalQueueGate { ResultToReturn = ScriptedSessionInfoProvider.Unlocked() };

        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], approval, dispatch, queueGate: queueGate,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.Equal(1, queueGate.CallCount);
        Assert.Equal(1, approval.CallCount);
        Assert.True(executor.Invoked);
        Assert.IsType<ResultMessage>(result);
    }

    [Fact]
    public async Task ProcessAsync_PreviewRequest_NeverConsultsTheQueueGate()
    {
        // Preview has nothing to display and no human to interrupt — session gating simply does
        // not apply. ThrowIfCalled proves this rather than merely asserting CallCount == 0.
        var audit = new InMemoryAuditSink();
        var queueGate = new FakeApprovalQueueGate { ThrowIfCalled = true };
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Preview, PebCapabilities.Cmd], new ThrowingApprovalGateway(),
            NoOpDispatch(audit), queueGate: queueGate,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(preview: true), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.IsType<PreviewResponse>(result);
        Assert.Equal(0, queueGate.CallCount);
    }

    [Fact]
    public async Task ProcessAsync_WhenGateMustWait_EmitsExactlyOneQueuedMessage_BeforeTheTerminalMessage()
    {
        var audit = new InMemoryAuditSink();
        var queueGate = new FakeApprovalQueueGate
        {
            InvokeOnQueued = true,
            OnQueuedSnapshot = ScriptedSessionInfoProvider.Locked(),
            ResultToReturn = ScriptedSessionInfoProvider.Unlocked()
        };
        var approval = new RecordingApprovalGateway { ResultToReturn = null }; // human denies, doesn't matter here
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], approval, NoOpDispatch(audit), queueGate: queueGate,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var intermediates = new List<PebMessage>();
        Task OnIntermediate(PebMessage msg, CancellationToken ct)
        {
            intermediates.Add(msg);
            return Task.CompletedTask;
        }

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None, OnIntermediate);

        Assert.Single(intermediates);
        var queued = Assert.IsType<QueuedMessage>(intermediates[0]);
        Assert.Equal(InteractiveSessionAvailability.Locked, queued.Availability);
        Assert.IsType<DeniedMessage>(result); // terminal message still arrives afterward
    }

    [Fact]
    public async Task ProcessAsync_RateLimiterDenies_IsDeniedWithRateLimited_BeforeTouchingTheQueueGate()
    {
        var audit = new InMemoryAuditSink();
        var rateLimiter = new FakeRateLimiter
        {
            DecisionToReturn = new RateLimitDecision(false, "Burst limit exceeded for test.")
        };
        var queueGate = new FakeApprovalQueueGate { ThrowIfCalled = true };
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], new ThrowingApprovalGateway(), NoOpDispatch(audit),
            queueGate: queueGate, rateLimiter: rateLimiter,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.RateLimited, denied.Reason);
        Assert.Equal(1, rateLimiter.CallCount);
        Assert.Equal(0, queueGate.CallCount);
    }

    [Fact]
    public async Task ProcessAsync_RateLimiterAllows_ProceedsNormally()
    {
        var audit = new InMemoryAuditSink();
        var rateLimiter = new FakeRateLimiter { DecisionToReturn = RateLimitDecision.Allow };
        var queueGate = new FakeApprovalQueueGate { ResultToReturn = ScriptedSessionInfoProvider.Unlocked() };
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Preview, PebCapabilities.Cmd], new ThrowingApprovalGateway(),
            NoOpDispatch(audit), queueGate: queueGate, rateLimiter: rateLimiter,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(
            TestFakes.ExecRequest(preview: true), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.IsType<PreviewResponse>(result);
        Assert.Equal(1, rateLimiter.CallCount);
    }
}
