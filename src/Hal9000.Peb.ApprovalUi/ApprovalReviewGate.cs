namespace Hal9000.Peb.ApprovalUi;

internal static class ApprovalReviewGate
{
    // No sticky "reviewed" state: scrolling away or invalidating layout revokes approval.
    internal static bool IsReady(bool populated, bool layoutValid, double extentHeight,
        double viewportHeight, double verticalOffset, double viewportWidth)
    {
        if (!populated || !layoutValid || !double.IsFinite(extentHeight) ||
            !double.IsFinite(viewportHeight) || !double.IsFinite(verticalOffset) ||
            !double.IsFinite(viewportWidth) || extentHeight <= 0 || viewportHeight <= 0 ||
            viewportWidth <= 0 || verticalOffset < 0) return false;
        double end = Math.Max(0, extentHeight - viewportHeight);
        // WPF uses the same extent-minus-viewport maximum; do not round away unseen content.
        return verticalOffset == end;
    }
}
