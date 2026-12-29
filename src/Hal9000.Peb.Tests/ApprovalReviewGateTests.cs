using Hal9000.Peb.ApprovalUi;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ApprovalReviewGateTests
{
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public void EmptyOrStaleLayoutCannotAuthorize(bool populated, bool valid) =>
        Assert.False(ApprovalReviewGate.IsReady(populated, valid, 100, 200, 0, 600));

    [Fact]
    public void LongContentRequiresCurrentEndAndRevokesWhenScrollingUp()
    {
        Assert.False(ApprovalReviewGate.IsReady(true, true, 5000, 300, 0, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 5000, 300, 4699.99, 600));
        Assert.True(ApprovalReviewGate.IsReady(true, true, 5000, 300, 4700, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 5000, 300, 4600, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 5000, 300, 4701, 600));
    }

    [Fact]
    public void FullyVisibleOrdinaryRequestCanBeApproved() =>
        Assert.True(ApprovalReviewGate.IsReady(true, true, 100, 200, 0, 600));

    [Fact]
    public void ViewportShrinkOrContentGrowthRevokesApproval()
    {
        Assert.True(ApprovalReviewGate.IsReady(true, true, 500, 200, 300, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 600, 200, 300, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 500, 100, 300, 600));
    }

    [Fact]
    public void InvalidGeometryFailsClosed()
    {
        foreach (double invalid in new[] { double.NaN, double.PositiveInfinity, double.NegativeInfinity, -1d })
        {
            Assert.False(ApprovalReviewGate.IsReady(true, true, invalid, 100, 0, 600));
            Assert.False(ApprovalReviewGate.IsReady(true, true, 100, invalid, 0, 600));
            Assert.False(ApprovalReviewGate.IsReady(true, true, 100, 100, invalid, 600));
            Assert.False(ApprovalReviewGate.IsReady(true, true, 100, 100, 0, invalid));
        }
        Assert.False(ApprovalReviewGate.IsReady(true, true, 0, 100, 0, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 100, 0, 0, 600));
        Assert.False(ApprovalReviewGate.IsReady(true, true, 100, 100, 0, 0));
    }
}
