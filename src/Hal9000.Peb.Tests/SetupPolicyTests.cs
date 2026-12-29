using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SetupPolicyTests
{
    private const string HealthyStartup = "Core version: 1.2.5.0\nClient pipe: listening\nControl pipe: listening (Helper reachable)\nAdmin pipe: reachable";
    private static string Starting => HealthyStartup.Replace("Client pipe: listening", "Client pipe: NOT listening");

    [Fact]
    public async Task HealthyStartupDoesNotWait()
    {
        int reads = 0;
        await SetupPolicy.WaitForHealthyDiagnosticsAsync(() => { reads++; return Task.FromResult(HealthyStartup); },
            _ => { }, () => throw new InvalidOperationException("Healthy startup must not wait"));
        Assert.Equal(1, reads);
    }

    [Fact]
    public async Task ClientPipeStartupRaceRetriesReadOnlyDiagnosticsUntilHealthy()
    {
        int reads = 0, waits = 0;
        var reports = new List<string>();
        await SetupPolicy.WaitForHealthyDiagnosticsAsync(() => Task.FromResult(++reads < 3 ? Starting : HealthyStartup),
            reports.Add, () => { waits++; return Task.CompletedTask; });
        Assert.Equal(3, reads);
        Assert.Equal(2, waits);
        Assert.Equal(HealthyStartup, reports[^1]);
        Assert.Equal(2, reports.Count(s => s == Starting));
    }

    [Fact]
    public async Task PersistentMissingClientPipeFailsAfterBoundedRetries()
    {
        int reads = 0, waits = 0;
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SetupPolicy.WaitForHealthyDiagnosticsAsync(
            () => { reads++; return Task.FromResult(Starting); }, _ => { },
            () => { waits++; return Task.CompletedTask; }));
        Assert.Equal(31, reads);
        Assert.Equal(30, waits);
        Assert.Contains("Client pipe", error.Message);
    }

    [Theory]
    [InlineData("version")]
    [InlineData("control")]
    [InlineData("admin")]
    [InlineData("empty")]
    [InlineData("duplicate")]
    [InlineData("unexpected-client-state")]
    public async Task OtherDiagnosticFailuresAreNotRetriedOrAccepted(string failure)
    {
        string status = failure switch
        {
            "version" => Starting.Replace("1.2.5.0", "1.2.0.0"),
            "control" => Starting.Replace("Control pipe: listening", "Control pipe: NOT listening"),
            "admin" => Starting.Replace("Admin pipe: reachable", "Admin pipe: NOT reachable"),
            "empty" => "",
            "duplicate" => Starting + "\nClient pipe: NOT listening",
            _ => Starting.Replace("Client pipe: NOT listening", "Client pipe: NOT available")
        };
        int reads = 0, waits = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() => SetupPolicy.WaitForHealthyDiagnosticsAsync(
            () => { reads++; return Task.FromResult(status); }, _ => { },
            () => { waits++; return Task.CompletedTask; }));
        Assert.Equal(1, reads);
        Assert.Equal(0, waits);
    }

    [Fact]
    public async Task DiagnosticCommandFailurePropagatesWithoutRetry()
    {
        var expected = new IOException("synthetic command failure");
        var actual = await Assert.ThrowsAsync<IOException>(() => SetupPolicy.WaitForHealthyDiagnosticsAsync(
            () => Task.FromException<string>(expected), _ => { },
            () => throw new InvalidOperationException("Command failure must not wait")));
        Assert.Same(expected, actual);
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void EveryRequiredAuthorizationPrecedesAnyMutation(bool needsTrust, bool needsRuntime)
    {
        var preflight = new PreflightResult("test", needsRuntime, needsTrust, null, true);
        for (int mask = 0; mask < 8; mask++)
        {
            bool hash = (mask & 1) != 0, op = (mask & 2) != 0, trust = (mask & 4) != 0;
            bool mutated = false;
            Exception? error = Record.Exception(() =>
            {
                SetupPolicy.RequireAuthorizations(preflight, hash, op, trust);
                mutated = true;
            });
            bool expected = hash && op && (!needsTrust || trust);
            Assert.Equal(expected, mutated);
            Assert.Equal(expected, error is null);
        }
    }

    [Fact]
    public void MissingIndependentAuthenticationCannotReachMutation()
    {
        var error = Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireAuthorizations(
            new("test", false, true, null, false), true, true, true));
        Assert.Contains("official HTTPS reference", error.Message);
    }

    [Fact]
    public void FailureLoggingKeepsSafeReasonAndNeverArbitraryExceptionOrInnerMessages()
    {
        const string secret = "test-only-private-material-must-not-be-retained";
        foreach (Exception error in new Exception[] {
            new InvalidOperationException(secret, new Exception(secret)), new IOException(secret),
            new UnauthorizedAccessException(secret), new System.Text.Json.JsonException(secret) })
        {
            string log = SetupFailure.Describe("preflight", error);
            Assert.DoesNotContain(secret, log);
            Assert.DoesNotContain(secret, SetupFailure.ForUser("installed-state verification", error));
            Assert.Contains(error.GetType().Name, log);
            Assert.Contains("HRESULT", log);
        }
        Assert.Contains("Known refusal", SetupFailure.Describe("authorization", SetupFailure.Refuse("Known refusal")));
        Assert.Contains("Known refusal", SetupFailure.ForUser("authorization", SetupFailure.Refuse("Known refusal")));
    }

    [Theory]
    [InlineData("Microsoft runtime installation", "Microsoft components")]
    [InlineData("private certificate trust", "Certificate or release verification")]
    [InlineData("independent trust authentication", "Certificate or release verification")]
    [InlineData("existing installation and trust inspection", "Certificate or release verification")]
    [InlineData("PEB production installation", "installing its services")]
    [InlineData("installed-state verification", "startup and installation checks")]
    [InlineData("operator resolution", "operator could not be confirmed")]
    public void UserFacingFailureDistinguishesStagesWithoutLeakingTechnicalExceptionText(string stage, string expected)
    {
        const string sensitive = "synthetic-private-input-not-for-display";
        string message = SetupFailure.ForUser(stage, new InvalidOperationException(sensitive));
        Assert.Contains(expected, message);
        Assert.DoesNotContain(sensitive, message);
        Assert.DoesNotContain("HRESULT", message);
        Assert.Contains("HRESULT", SetupFailure.Describe(stage, new InvalidOperationException(sensitive)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("unqualified-sensitive-input")]
    public void AccountValidationRetainsActionableGuidanceWithoutEchoingInput(string account)
    {
        var error = Assert.Throws<InvalidOperationException>(() => InteractiveAccount.Resolve(account));
        string log = SetupFailure.Describe("operator resolution", error);
        Assert.Contains("Enter a qualified Windows account", log);
        Assert.DoesNotContain("unqualified-sensitive-input", log);
    }

    [Theory]
    [InlineData("Configuration preflight failed")]
    [InlineData("Protected release-image provisioning failed")]
    [InlineData("Copied release image did not pass production preflight")]
    [InlineData("Installation failed")]
    public void ChildFailureStageIsRetainedWithoutExceptionSuffixOrOtherOutput(string category)
    {
        const string secret = "sensitive-config-test-value";
        string log = SetupFailure.ChildResult("Hal9000.Peb.Installer.exe", 1, secret + "\n[installer] " + category + ": " + secret);
        Assert.Contains("PEB failure category: " + category, log);
        Assert.DoesNotContain(secret, log);
        Assert.Equal("Hal9000.Peb.Installer.exe exit=1", SetupFailure.ChildResult("Hal9000.Peb.Installer.exe", 1, secret));
    }

    [Fact]
    public void InstallerLifecycleDiagnosticsKeepBoundedFactsWithoutArgumentsOrSecrets()
    {
        const string secret = "sensitive-config-test-value";
        string backup = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "HAL9000PEB", "peb-config.json.preupgrade-0123456789abcdef0123456789abcdef.json");
        string output = $"[installer] sc.exe create HAL9000PEB.Core binPath= {secret}\n" +
            $"[installer] Actual state 'HAL9000PEB.Helper': status=StopPending, binPath={secret}\n" +
            $"[installer] Protected prior config: {backup}\n" +
            $"[installer] Protected prior config: {backup}{secret}\n" +
            $"[installer] Installation failed: Service 'HAL9000PEB.Helper' did not reach Stopped within 30000ms; actual status=StopPending, binPath={secret}\n" +
            $"[installer] sc.exe start {secret}";
        string log = SetupFailure.ChildResult("Hal9000.Peb.Installer.exe", 1, output);
        Assert.Contains("PEB service action: create HAL9000PEB.Core", log);
        Assert.Contains("PEB actual state: HAL9000PEB.Helper status=StopPending", log);
        Assert.Contains("PEB service timeout: HAL9000PEB.Helper; expected Stopped; 30000ms; actual status=StopPending", log);
        Assert.Contains("Protected prior config: " + backup, log);
        Assert.DoesNotContain(secret, log);
        Assert.Contains("PEB service action: create HAL9000PEB.Core", SetupFailure.ChildResult("Hal9000.Peb.Installer.exe", 0, output));
        Assert.Equal("other.exe exit=1", SetupFailure.ChildResult("other.exe", 1, output));
    }

    [Theory]
    [InlineData("Microsoft.NETCore.App 10.0.16 [C:\\Program Files\\dotnet\\shared]", true)]
    [InlineData("Microsoft.NETCore.App 10.0.12 [C:\\Program Files\\dotnet\\shared]", true)]
    [InlineData("Microsoft.NETCore.App 10.0.0 [C:\\Program Files\\dotnet\\shared]", true)]
    [InlineData("Microsoft.NETCore.App 9.0.12 [C:\\Program Files\\dotnet\\shared]", false)]
    [InlineData("Microsoft.NETCore.App 11.0.0 [C:\\Program Files\\dotnet\\shared]", false)]
    [InlineData("Microsoft.NETCore.App 10.0.0-preview.1 [C:\\Program Files\\dotnet\\shared]", false)]
    [InlineData("Microsoft.WindowsDesktop.App 10.0.12 [C:\\Program Files\\dotnet\\shared]", false)]
    [InlineData("", false)]
    public void RuntimeDetectionRequiresTheRequestedStableMajor(string output, bool present) =>
        Assert.Equal(present, SetupPolicy.HasRuntime(output, "Microsoft.NETCore.App"));

    [Theory]
    [InlineData(0, false)]
    [InlineData(3010, true)]
    [InlineData(1641, true)]
    public void RuntimeRestartIsDistinctFromFailure(int code, bool restart)
    {
        SetupPolicy.RequireDependencySuccess(code);
        Assert.Equal(restart, SetupPolicy.RebootRequired(code));
    }

    [Theory]
    [InlineData(1603)]
    [InlineData(1618)]
    [InlineData(-1)]
    public void RealRuntimeFailureIsNotReportedAsSuccess(int code) =>
        Assert.Contains(code.ToString(), Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireDependencySuccess(code)).Message);

    [Theory]
    [InlineData("../key")]
    [InlineData("payload/../../key")]
    [InlineData("C:/Windows/file")]
    [InlineData("/absolute")]
    [InlineData("payload\\file")]
    [InlineData("payload/file:stream")]
    [InlineData("payload//file")]
    public void BundleCannotEscapeProtectedStaging(string path) =>
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.SafeRelativePath(path));

    [Fact]
    public void ConfirmedOperatorIsPassedAsOneArgumentWithoutUsingElevationIdentity()
    {
        const string selected = "S-1-5-21-10-20-30-1001";
        Assert.Equal(new[] { "--production", "--require-signed", "--allowed-user-sid", selected }, SetupPolicy.InstallerArguments(selected));
        SetupPolicy.RequireExistingOperator(null, selected);
        SetupPolicy.RequireExistingOperator(selected, selected);
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireExistingOperator(selected, "S-1-5-21-10-20-30-500"));
    }

    [Fact]
    public void StatusExitZeroAloneDoesNotProveLiveHealth()
    {
        const string healthy = "Core version: 1.2.5.0\nClient pipe: listening\nControl pipe: listening (Helper reachable)\nAdmin pipe: reachable";
        SetupPolicy.RequireHealthyDiagnostics(healthy);
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireHealthyDiagnostics(healthy.Replace("Admin pipe: reachable", "Admin pipe: NOT reachable")));
        Assert.Throws<InvalidOperationException>(() => SetupPolicy.RequireHealthyDiagnostics(healthy.Replace("1.2.5.0", "1.1.5.0")));
    }

    [Theory]
    [InlineData("1.1.3", true)]
    [InlineData("1.1.4", true)]
    [InlineData("1.1.5", true)]
    [InlineData("1.2.0", true)]
    [InlineData("1.2.1", true)]
    [InlineData("1.2.2", true)]
    [InlineData("1.2.3", true)]
    [InlineData("1.2.4", true)]
    [InlineData("1.2.5", false)]
    [InlineData("1.3.0", false)]
    [InlineData("1.1.2", false)]
    [InlineData("1.2.0.0", false)]
    [InlineData(null, false)]
    public void UpgradeVersionGateIncludesPreviousReleaseButRefusesRepairAndUnknownVersions(string? version, bool supported)
        => Assert.Equal(supported, SetupPolicy.IsSupportedUpgrade(version));
}
