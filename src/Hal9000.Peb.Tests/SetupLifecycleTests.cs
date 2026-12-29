using Hal9000.Peb.Installer;
using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SetupLifecycleTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void InstallationButtonAndEngineRequireTheSameApplicableConsents(bool needsTrust, bool needsRuntime)
    {
        var result = new PreflightResult("fixture", needsRuntime, needsTrust, null, true);
        for (int mask = 0; mask < 8; mask++)
        {
            bool hash = (mask & 1) != 0, op = (mask & 2) != 0, trust = (mask & 4) != 0;
            bool engineAllowed = Record.Exception(() => SetupPolicy.RequireAuthorizations(result, hash, op, trust)) is null;
            Assert.Equal(engineAllowed, SetupPresentation.CanInstall(result, true, hash, op, trust));
            Assert.False(SetupPresentation.CanInstall(result, false, hash, op, trust));
        }
    }

    [Fact]
    public void AlreadyInstalledIsAnInformationalStateAndNeverAuthorizesOverwrite()
    {
        var result = new PreflightResult("fixture", false, false, "SID", false, true, SetupPolicy.Version,
            "HAL9000PEB.Core: Running\nHAL9000PEB.Helper: Running");
        string text = SetupPresentation.Preflight(result, new("MACHINE\\Operator", "SID"));
        Assert.Contains($"Praetorian Elevation Broker v{SetupPolicy.Version} is already installed", text);
        Assert.Contains("HAL9000PEB.Helper: Running", text);
        Assert.DoesNotContain("legacy", text);
        Assert.False(SetupPresentation.CanInstall(result, true, true, true, true));
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireAuthorizations(result, true, true, true));
    }

    private static ServiceState[] Healthy(string version) => new[] { "Core", "Helper" }.Select(component => new ServiceState(
        "HAL9000PEB." + component,
        '"' + Path.Combine(ReleaseImageProvisioner.ProductRoot, version, $"Hal9000.Peb.{component}.exe") + '"',
        component == "Core" ? "NT SERVICE\\HAL9000PEB.Core" : "LocalSystem", 2, "Running")).ToArray();

    [Fact]
    public void CurrentVersionAndApprovedPredecessorHaveValidServiceLayouts()
    {
        Assert.Equal(SetupPolicy.Version, SetupPolicy.RequireSupportedServices(Healthy(SetupPolicy.Version), ReleaseImageProvisioner.ProductRoot));
        Assert.Equal("1.2.3", SetupPolicy.RequireSupportedServices(Healthy("1.2.3"), ReleaseImageProvisioner.ProductRoot));
    }

    [Theory]
    [InlineData("Stopped")]
    [InlineData("StopPending")]
    [InlineData("Paused")]
    public void SameVersionUnhealthyServiceReportsItsActualStatus(string status)
    {
        var services = Healthy(SetupPolicy.Version);
        services[1] = services[1] with { State = status };
        string error = Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireSupportedServices(services, ReleaseImageProvisioner.ProductRoot)).Message;
        Assert.Contains(status, error); Assert.Contains("HAL9000PEB.Helper", error);
        Assert.DoesNotContain("unsupported", error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("state")]
    [InlineData("account")]
    [InlineData("path")]
    [InlineData("version")]
    public void ExistingServiceFailuresHaveAnInstallationHeadingAndRetainTheirSafeReason(string failure)
    {
        var services = Healthy(failure == "version" ? "0.0.0" : SetupPolicy.Version);
        services[1] = failure switch
        {
            "state" => services[1] with { State = "Stopped" },
            "account" => services[1] with { Account = "Unexpected" },
            "path" => services[1] with { Path = services[1].Path.Trim('"') },
            _ => services[1]
        };
        var error = Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireSupportedServices(services, ReleaseImageProvisioner.ProductRoot));
        string message = SetupFailure.ForUser("existing installation inspection", error);
        Assert.StartsWith("The existing PEB installation did not pass its checks.\n", message);
        Assert.Contains(error.Message, message);
        Assert.DoesNotContain("Certificate or release verification could not complete.", message);
        Assert.Contains("FAIL [existing installation inspection]: " + error.Message,
            SetupFailure.Describe("existing installation inspection", error));
    }

    [Theory]
    [InlineData("private certificate trust")]
    [InlineData("independent trust authentication")]
    [InlineData("authenticated payload verification")]
    public void TrustFailuresKeepTheirCertificateHeadingAndSanitizeUnexpectedMessages(string stage)
    {
        string message = SetupFailure.ForUser(stage, new InvalidOperationException("sensitive-fixture-input"));
        Assert.StartsWith("Certificate or release verification could not complete.\n", message);
        Assert.DoesNotContain("sensitive-fixture-input", message);
        Assert.DoesNotContain("sensitive-fixture-input", SetupFailure.Describe(stage, new InvalidOperationException("sensitive-fixture-input")));
    }

    [Theory]
    [InlineData("account")]
    [InlineData("start")]
    [InlineData("path")]
    [InlineData("mixed")]
    [InlineData("duplicate")]
    public void SameVersionRecognitionDoesNotRelaxServiceIdentityChecks(string failure)
    {
        var services = Healthy(SetupPolicy.Version);
        services[1] = failure switch
        {
            "account" => services[1] with { Account = "Unexpected" },
            "start" => services[1] with { Start = 3 },
            "path" => services[1] with { Path = services[1].Path.Trim('"') },
            "mixed" => Healthy("1.2.3")[1],
            _ => services[0]
        };
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireSupportedServices(services, ReleaseImageProvisioner.ProductRoot));
    }

    [Fact]
    public void GuidanceIdentifiesTheNextOutstandingDecision()
    {
        var result = new PreflightResult("fixture", true, true, null, true);
        Assert.Contains("Check installation once", SetupPresentation.NextStep(null, false, true, false, false));
        Assert.Contains("Verify operator", SetupPresentation.NextStep(result, false, true, false, true));
        Assert.Contains("resolved operator", SetupPresentation.NextStep(result, true, true, false, false));
        Assert.Contains("certificate", SetupPresentation.NextStep(result, true, true, true, false));
        Assert.Contains("automatically", SetupPresentation.RuntimeStatus(result));
        Assert.Contains("complete", SetupPresentation.NextStep(result, true, true, true, true));
    }

    [Fact]
    public void InstalledAppsValuesNameTheCurrentProductAndQuoteTheUninstaller()
    {
        string target = Path.Combine(ReleaseImageProvisioner.ProductRoot, SetupPolicy.Version);
        var values = WindowsAppLifecycle.RegistrationValues(target, SetupPolicy.Version);
        Assert.Equal("Praetorian Elevation Broker", values["DisplayName"]);
        Assert.Equal("Praetorian Systems", values["Publisher"]);
        Assert.Equal(SetupPolicy.Version, values["DisplayVersion"]);
        Assert.Equal('"' + Path.Combine(target, "Hal9000.Peb.Installer.exe") + "\" --uninstall-ui", values["UninstallString"]);
        Assert.Equal('"' + Path.Combine(target, "Hal9000.Peb.Installer.exe") + "\",0", values["DisplayIcon"]);
        Assert.Equal(1, values["NoRepair"]); Assert.Equal(1, values["NoModify"]);
    }

    [Theory]
    [InlineData("..")]
    [InlineData("1.2.4/../other")]
    [InlineData("1.2.4:stream")]
    public void LifecycleTargetsCannotEscapeTheExactApplicationVersion(string version) =>
        Assert.Throws<InvalidOperationException>(() => WindowsAppLifecycle.RequireTarget(Path.Combine(ReleaseImageProvisioner.ProductRoot, version), version));

    [Fact]
    public void LifecycleCannotTargetProtectedStateOrAnotherRelease()
    {
        Assert.Throws<InvalidOperationException>(() => WindowsAppLifecycle.RequireTarget(
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HAL9000PEB"), SetupPolicy.Version));
        Assert.Throws<InvalidOperationException>(() => WindowsAppLifecycle.RequireTarget(
            Path.Combine(ReleaseImageProvisioner.ProductRoot, "1.2.3"), SetupPolicy.Version));
    }
}
