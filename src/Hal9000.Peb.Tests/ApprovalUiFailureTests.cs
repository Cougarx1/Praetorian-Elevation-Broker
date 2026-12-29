using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ApprovalUiFailureTests
{
    [Theory]
    [InlineData("APPROVED:nonce", true)]
    [InlineData("DENIED:nonce", false)]
    public void AuthenticatedDecisionIsClassified(string decision, bool approved)
        => Assert.Equal(approved, HelperApproval.IsApprovedDecision(Result(decision), "nonce", 5, "owner"));

    [Theory]
    [InlineData(null)]
    [InlineData("APPROVED:wrong")]
    [InlineData("DENIED:wrong")]
    [InlineData("garbage")]
    public void MissingOrInvalidDecisionIsNotHumanDenial(string? decision)
        => Assert.Throws<ApprovalUiUnavailableException>(() =>
            HelperApproval.IsApprovedDecision(Result(decision), "nonce", 5, "owner"));

    [Fact]
    public void FailureAndWrongSessionOrSidNeverApprove()
    {
        var result = Result("APPROVED:nonce");
        foreach (var bad in new[] { result with { Success = false }, result with { SessionId = 6 }, result with { UserSid = "other" } })
            Assert.Throws<ApprovalUiUnavailableException>(() => HelperApproval.IsApprovedDecision(bad, "nonce", 5, "owner"));
    }

    [Fact]
    public async Task UiFailureAuditsErrorWithoutDispatchOrClaimingUserDenial()
    {
        var audit = new InMemoryAuditSink();
        using var signer = DevSigner.Create();
        var executor = new FakeExecutor(RunnerKind.Cmd);
        var pipeline = new RequestPipeline(audit, [PebCapabilities.Cmd], new FailedUi(),
            new Dispatch(signer, [executor], audit), clientSessionId: 5, clientUserSid: "owner");
        var result = Assert.IsType<DeniedMessage>(await pipeline.ProcessAsync(
            TestFakes.ExecRequest(), TestFakes.DemoClient(), new NullOutputSink(), CancellationToken.None));
        Assert.Equal(DenialReason.Error, result.Reason);
        Assert.False(executor.Invoked);
    }

    private static HelperResult Result(string? decision) => new()
        { RequestId = Guid.NewGuid(), Success = true, Decision = decision, SessionId = 5, UserSid = "owner" };

    private sealed class FailedUi : IApprovalGateway
    {
        public Task<ApprovedRequest?> RequestAsync(CommandDescriptor descriptor, Guid requestId, string clientId,
            int targetSessionId, string targetUserSid, CancellationToken cancellationToken)
            => throw new ApprovalUiUnavailableException("Synthetic UI startup failure");
    }
}
