using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SetupRefinementTests
{
    [Theory]
    [InlineData(false, false, "Install PEB")]
    [InlineData(true, false, "Install PEB")]
    [InlineData(false, true, "Upgrade PEB")]
    [InlineData(true, true, "Upgrade PEB")]
    public void ActionAlwaysNamesTheInstallationScope(bool needsTrust, bool upgrade, string expected)
    {
        var result = new PreflightResult("fixture", true, needsTrust, upgrade ? "existing-sid" : null, needsTrust);
        Assert.Equal(expected, SetupPresentation.InstallAction(result));
        Assert.Equal("Installed", SetupPresentation.InstallAction(result with { AlreadyInstalled = true }));
        Assert.Equal("Install PEB", SetupPresentation.InstallAction(null));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RequiredRuntimeDoesNotSubstituteForTrustConsent(bool runtimeMissing)
    {
        var result = new PreflightResult("fixture", runtimeMissing, true, null, true);
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireAuthorizations(result, true, true, false));
        SetupPolicy.RequireAuthorizations(result, true, true, true);
        Assert.True(SetupPresentation.CanInstall(result, true, true, true, true));
    }

    [Fact]
    public void TrustAndRuntimeGuidanceDistinguishesActionsFromInformation()
    {
        var trusted = new PreflightResult("fixture", false, false, null);
        Assert.Contains("No action is required", SetupPresentation.TrustStatus(trusted));
        Assert.Contains("No authorization required", SetupPresentation.TrustAuthorization(trusted));
        Assert.Contains("No action required", SetupPresentation.RuntimeStatus(trusted));
        var missing = trusted with { NeedsRuntime = true, NeedsTrust = true, TrustReferenceVerified = true };
        Assert.Contains("must be established", SetupPresentation.TrustStatus(missing));
        Assert.Contains("extends beyond PEB", SetupPresentation.TrustAuthorization(missing));
        Assert.Contains("automatically", SetupPresentation.RuntimeStatus(missing));
        var failed = missing with { TrustReferenceVerified = false };
        Assert.Contains("blocked", SetupPresentation.TrustStatus(failed));
        Assert.False(SetupPresentation.CanInstall(failed, true, true, true, true));
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireAuthorizations(failed, true, true, true));
    }
}
