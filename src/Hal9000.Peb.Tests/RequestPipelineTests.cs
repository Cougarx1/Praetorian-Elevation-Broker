using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "preview short-circuit" (review #6) — a preview request must return
/// exactly what would run without ever reaching the approval gateway or Dispatch. Uses
/// <see cref="ThrowingApprovalGateway"/> so the test FAILS LOUDLY (not silently) if a future
/// change accidentally routes preview through approval.
/// </summary>
public sealed class RequestPipelineTests
{
    private static Dispatch NoOpDispatch(InMemoryAuditSink audit) =>
        new(DevSigner.Create(), Array.Empty<IExecutor>(), audit);

    [Fact]
    public async Task ProcessAsync_WithPreviewTrue_NeverCallsTheApprovalGateway()
    {
        var audit = new InMemoryAuditSink();
        var pipeline = new RequestPipeline(
            audit,
            grantedCapabilities: [PebCapabilities.Preview, PebCapabilities.Cmd],
            approval: new ThrowingApprovalGateway(),
            dispatch: NoOpDispatch(audit));

        var request = TestFakes.ExecRequest(preview: true);
        var result = await pipeline.ProcessAsync(request, TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var preview = Assert.IsType<PreviewResponse>(result);
        Assert.Equal(request.RequestId, preview.RequestId);
        Assert.Equal(request.ToDescriptor().ComputeSha256(), preview.CommandHash);
    }

    [Fact]
    public async Task ProcessAsync_WithPreviewTrue_AuditsAPreviewEvent_NotARequestOrApprovalEvent()
    {
        var audit = new InMemoryAuditSink();
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Preview, PebCapabilities.Cmd],
            new ThrowingApprovalGateway(), NoOpDispatch(audit));

        await pipeline.ProcessAsync(TestFakes.ExecRequest(preview: true), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.Single(audit.Entries);
        Assert.Equal(Hal9000.Peb.Contracts.Audit.AuditEventType.Preview, audit.Entries[0].EventType);
    }

    [Fact]
    public async Task ProcessAsync_WithPreviewTrue_ButPreviewNotNegotiated_IsDeniedWithoutApproval()
    {
        var audit = new InMemoryAuditSink();
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], // preview NOT in the granted set
            new ThrowingApprovalGateway(), NoOpDispatch(audit));

        var result = await pipeline.ProcessAsync(TestFakes.ExecRequest(preview: true), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.NotNegotiated, denied.Reason);
    }

    [Fact]
    public async Task ProcessAsync_MissingReason_IsDeniedBeforeAnyApprovalOrPreviewLogic()
    {
        var audit = new InMemoryAuditSink();
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Preview, PebCapabilities.Cmd],
            new ThrowingApprovalGateway(), NoOpDispatch(audit));

        var request = TestFakes.ExecRequest() with { Reason = "" };
        var result = await pipeline.ProcessAsync(request, TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.MissingReason, denied.Reason);
    }

    [Fact]
    public async Task ProcessAsync_CapabilityNotNegotiated_IsDeniedBeforeApproval()
    {
        var audit = new InMemoryAuditSink();
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Preview], // Cmd not granted
            new ThrowingApprovalGateway(), NoOpDispatch(audit));

        var result = await pipeline.ProcessAsync(TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.NotNegotiated, denied.Reason);
    }

    [Fact]
    public async Task ProcessAsync_NonPreview_DoesReachApproval_AndUserDenial_ProducesUserDeniedWithoutDispatch()
    {
        var audit = new InMemoryAuditSink();
        var approval = new RecordingApprovalGateway { ResultToReturn = null }; // human denied
        var pipeline = new RequestPipeline(
            audit, [PebCapabilities.Cmd], approval, NoOpDispatch(audit),
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");

        var result = await pipeline.ProcessAsync(TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.Equal(1, approval.CallCount);
        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.UserDenied, denied.Reason);
    }

    [Fact]
    public async Task ProcessAsync_NonPreview_ApprovedRequest_IsHandedToDispatch()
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

        var pipeline = new RequestPipeline(audit, [PebCapabilities.Cmd], approval, dispatch,
            clientSessionId: 1, clientUserSid: "S-1-5-21-test");
        var result = await pipeline.ProcessAsync(TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None);

        Assert.Equal(1, approval.CallCount);
        Assert.True(executor.Invoked);
        Assert.IsType<ResultMessage>(result);
    }
}
