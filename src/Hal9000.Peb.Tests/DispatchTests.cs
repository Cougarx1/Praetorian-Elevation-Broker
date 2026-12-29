using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "Dispatch hash-mismatch rejection" (review #5). Dispatch is the ONLY code
/// allowed to invoke an executor, and it must never trust the calling context — only a valid
/// signature over the exact approved descriptor hash. These tests build real
/// <see cref="ApprovedRequest"/> instances (via <see cref="DevSigner"/>) and feed them through a
/// real <see cref="Dispatch"/>, not a mock of it.
/// </summary>
public sealed class DispatchTests
{
    private static ApprovedRequest Sign(DevSigner signer, CommandDescriptor descriptor) =>
        ApprovedRequest.CreateSigned(
            Guid.NewGuid(), "demo-client", 1, "S-1-5-21-test", descriptor, Guid.NewGuid().ToString("N"),
            "WORKSTATION\\approver", DateTimeOffset.UtcNow, signer);

    [Fact]
    public async Task ExecuteAsync_WithAValidApprovedRequest_InvokesTheMatchingExecutor_AndReturnsResult()
    {
        using var signer = DevSigner.Create();
        var descriptor = TestFakes.Descriptor(runner: RunnerKind.Cmd);
        var approved = Sign(signer, descriptor);
        var executor = new FakeExecutor(RunnerKind.Cmd, exitCode: 0);
        var audit = new InMemoryAuditSink();
        var dispatch = new Dispatch(signer, [executor], audit);

        var result = await dispatch.ExecuteAsync(
            approved, TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(),
            new NullOutputSink(), CancellationToken.None);

        Assert.True(executor.Invoked);
        var ok = Assert.IsType<ResultMessage>(result);
        Assert.True(ok.Approved);
        Assert.Equal(approved.DescriptorHash, ok.CommandHash);
    }

    [Fact]
    public async Task ExecuteAsync_WhenDescriptorHashDoesNotMatchTheApprovedDescriptor_IsDeniedBeforeExecution()
    {
        // Simulates the exact attack Dispatch exists to stop: the in-memory descriptor was
        // swapped for something else after approval, so IsTrustworthy must fail.
        using var signer = DevSigner.Create();
        var originalDescriptor = TestFakes.Descriptor();
        var approved = Sign(signer, originalDescriptor);

        var swapped = approved with
        {
            Descriptor = originalDescriptor with { Arguments = ["/c", "del /s /q C:\\"] }
        };

        var executor = new FakeExecutor(RunnerKind.Cmd);
        var audit = new InMemoryAuditSink();
        var dispatch = new Dispatch(signer, [executor], audit);

        var result = await dispatch.ExecuteAsync(
            swapped, TestFakes.ExecRequest(originalDescriptor), TestFakes.DemoClient(),
            new NullOutputSink(), CancellationToken.None);

        Assert.False(executor.Invoked); // never reached the executor
        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.SignatureInvalid, denied.Reason);
        Assert.Contains(audit.Entries, e => e.EventType == Hal9000.Peb.Contracts.Audit.AuditEventType.Denied);
    }

    [Fact]
    public async Task ExecuteAsync_WhenSignatureDoesNotVerify_IsDeniedBeforeExecution()
    {
        using var signerA = DevSigner.Create();
        using var signerB = DevSigner.Create(); // different key material, same nominal KeyId
        var descriptor = TestFakes.Descriptor();
        var approved = Sign(signerA, descriptor);

        var executor = new FakeExecutor(RunnerKind.Cmd);
        var dispatch = new Dispatch(signerB, [executor], new InMemoryAuditSink());

        var result = await dispatch.ExecuteAsync(
            approved, TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(),
            new NullOutputSink(), CancellationToken.None);

        Assert.False(executor.Invoked);
        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.SignatureInvalid, denied.Reason);
    }

    [Fact]
    public async Task ExecuteAsync_WithNoExecutorForTheRunnerKind_IsDeniedWithAnErrorReason()
    {
        using var signer = DevSigner.Create();
        var descriptor = TestFakes.Descriptor(runner: RunnerKind.PowerShell);
        var approved = Sign(signer, descriptor);

        // Only a Cmd executor is registered — nothing can handle PowerShell.
        var cmdExecutor = new FakeExecutor(RunnerKind.Cmd);
        var dispatch = new Dispatch(signer, [cmdExecutor], new InMemoryAuditSink());

        var result = await dispatch.ExecuteAsync(
            approved, TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(),
            new NullOutputSink(), CancellationToken.None);

        Assert.False(cmdExecutor.Invoked);
        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.Error, denied.Reason);
    }

    [Fact]
    public async Task ExecuteAsync_WhenExecutorThrows_ReturnsAnAuditedErrorInsteadOfPropagating()
    {
        using var signer = DevSigner.Create();
        var descriptor = TestFakes.Descriptor();
        var approved = Sign(signer, descriptor);
        var audit = new InMemoryAuditSink();
        var dispatch = new Dispatch(signer, [new ThrowingExecutor()], audit);

        var result = await dispatch.ExecuteAsync(
            approved, TestFakes.ExecRequest(descriptor), TestFakes.DemoClient(),
            new NullOutputSink(), CancellationToken.None);

        var denied = Assert.IsType<DeniedMessage>(result);
        Assert.Equal(DenialReason.Error, denied.Reason);
        Assert.Contains(audit.Entries, e => e.EventType == Hal9000.Peb.Contracts.Audit.AuditEventType.Error);
    }

    private sealed class ThrowingExecutor : IExecutor
    {
        public RunnerKind Runner => RunnerKind.Cmd;
        public bool CanHandle(ApprovedRequest request) => true;
        public Task<ExecutionResult> ExecuteAsync(ApprovedRequest request, ExecutionEnvironment environment, IOutputSink output, CancellationToken cancellationToken)
            => throw new InvalidOperationException("simulated executor failure");
    }
}
