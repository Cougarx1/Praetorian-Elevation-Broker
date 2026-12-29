using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Installer;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class PublisherTransitionTests
{
    private const string Sid = "S-1-5-21-100-200-300-1001";
    private const string ProductRoot = @"C:\Program Files\HAL9000PEB";
    private static readonly TransitionPolicy Policy = new(new string('A', 40), "Old test publisher", new string('B', 40), "New test publisher");
    private static string Bridge(string version) => Path.Combine(ProductRoot, version, "Hal9000.Peb.ClaudeCodeBridge.exe");
    private static TransitionService[] Services(string version) => [
        new("HAL9000PEB.Core", '"' + Path.Combine(ProductRoot, version, "Hal9000.Peb.Core.exe") + '"', @"NT SERVICE\HAL9000PEB.Core", 2, "Running"),
        new("HAL9000PEB.Helper", '"' + Path.Combine(ProductRoot, version, "Hal9000.Peb.Helper.exe") + '"', "LocalSystem", 2, "Running")];
    private static JsonObject Config(string version)
    {
        bool current = version == "1.2.5";
        return JsonSerializer.SerializeToNode(new Hal9000.Peb.Installer.PebConfig
        {
            Mode = "production", AuditDirectory = @"D:\Preserved audit",
            Clients = [new ClientRegistration { ClientId = "claude-code-bridge", FriendlyName = "Keep this name", ExecutablePath = Bridge(version),
                Publisher = current ? Policy.NewPublisher : Policy.OldPublisher, SigningCertThumbprint = current ? Policy.NewPin : Policy.OldPin,
                MinVersion = version + ".0", AllowedUserSid = Sid, Capabilities = ["native", "preview"] }]
        }, PebJson.Options)!.AsObject();
    }
    private static string Authenticate(string path, string pin, string publisher)
    {
        string version = Path.GetFileName(Path.GetDirectoryName(path))!;
        bool current = version == "1.2.5";
        if (pin != (current ? Policy.NewPin : Policy.OldPin) || publisher != (current ? Policy.NewPublisher : Policy.OldPublisher))
            throw new InvalidOperationException("Synthetic signature does not match required identity.");
        return version;
    }
    private static TransitionResult Validate(string version, JsonObject? config = null,
        TransitionService[]? services = null, Func<string, string, string, string>? authenticate = null, string sid = Sid,
        Action<string>? manifest = null, string incoming = "1.2.5") => PublisherTransition.Validate(Policy, incoming, sid, ProductRoot,
            services ?? Services(version), Encoding.UTF8.GetBytes((config ?? Config(version)).ToJsonString()), true, version == "1.2.5",
            authenticate ?? Authenticate, manifest ?? (_ => { }));

    [Theory]
    [InlineData("1.1.3")][InlineData("1.1.4")][InlineData("1.1.5")][InlineData("1.2.0")]
    [InlineData("1.2.1")][InlineData("1.2.2")][InlineData("1.2.3")][InlineData("1.2.4")]
    public void EachSupportedPredecessor_RequiresAuthenticatedServicesBridgeAndManifest(string version)
    {
        var calls = new List<string>(); bool manifestChecked = false;
        var result = Validate(version, authenticate: (path, pin, publisher) => { calls.Add(path); return Authenticate(path, pin, publisher); },
            manifest: directory => { Assert.Equal(Path.Combine(ProductRoot, version), directory); manifestChecked = true; });
        Assert.Equal(version, result.PreviousVersion); Assert.Equal(3, calls.Count); Assert.True(manifestChecked);
    }
    [Fact] public void FreshInstall_IsDistinctFromPartialState() => Assert.Null(PublisherTransition.Validate(Policy, "1.2.5", Sid, ProductRoot,
        [], null, false, false, (_, _, _) => throw new Exception("No predecessor to verify"), _ => throw new Exception()).PreviousVersion);
    [Fact] public void ExistingSuccessor_OnlyAllowsInspection() => Assert.True(Validate("1.2.5").AlreadyInstalled);

    [Theory]
    [InlineData("1.1.2")][InlineData("1.2.6")][InlineData("2.0.0")]
    public void UnsupportedOrNewerVersion_IsRejected(string version) => Assert.Throws<InvalidOperationException>(() => Validate(version));

    [Theory]
    [InlineData("Core")][InlineData("Helper")][InlineData("ClaudeCodeBridge")]
    public void WrongOrCrossedInstalledSigner_IsRejected(string component) => Assert.Throws<InvalidOperationException>(() => Validate("1.2.4",
        authenticate: (path, pin, name) => path.EndsWith("." + component + ".exe", StringComparison.Ordinal) ? throw new InvalidOperationException("wrong signer") : Authenticate(path, pin, name)));

    [Theory]
    [InlineData("path")][InlineData("operator")][InlineData("pin")][InlineData("publisher")][InlineData("minimum")][InlineData("missing")]
    public void UnsupportedManagedRegistration_IsRejected(string fault)
    {
        var config = Config("1.2.4"); var client = config["clients"]![0]!;
        switch (fault)
        {
            case "path": client["executablePath"] = Bridge("1.2.3"); break;
            case "operator": client["allowedUserSid"] = "S-1-5-21-100-200-300-1002"; break;
            case "pin": client["signingCertThumbprint"] = Policy.NewPin; break;
            case "publisher": client["publisher"] = Policy.NewPublisher; break;
            case "minimum": client["minVersion"] = "1.2.6.0"; break;
            case "missing": client["clientId"] = "unmanaged"; break;
        }
        if (fault == "operator") Assert.Throws<OperatorMismatchException>(() => Validate("1.2.4", config));
        else Assert.Throws<InvalidOperationException>(() => Validate("1.2.4", config));
    }
    [Fact]
    public void WrongSelectedOperator_IsRejectedWithSafeActionableGuidance()
    {
        var error = Assert.Throws<OperatorMismatchException>(() => Validate("1.2.4", sid: "S-1-5-21-100-200-300-1002"));
        string ui = Praetorian.Peb.Setup.SetupFailure.ForUser("existing installation inspection", error);
        Assert.Contains("This installation is registered to SID " + Sid, ui);
        Assert.Contains("Select that operator", ui);
        Assert.DoesNotContain("Contact the administrator", ui);
        string log = Praetorian.Peb.Setup.SetupFailure.Describe("existing installation inspection", error);
        Assert.Contains(OperatorMismatchException.SafeReason, log);
        Assert.DoesNotContain(Sid, log);
        Assert.DoesNotContain("S-1-5-21-100-200-300-1002", ui + log);
    }
    [Fact] public void InvalidInstalledManifest_IsRejected() => Assert.Throws<InvalidOperationException>(() => Validate("1.2.4", manifest: _ => throw new InvalidOperationException("manifest mismatch")));
    [Fact] public void IncomingDowngrade_IsRejected() => Assert.Throws<InvalidOperationException>(() => Validate("1.2.4", incoming: "1.2.3"));
    [Fact] public void MixedServiceVersions_AreRejected() => Assert.Throws<InvalidOperationException>(() => Validate("1.2.4", services: [Services("1.2.4")[0], Services("1.2.3")[1]]));
    [Fact] public void MissingService_IsRejected() => Assert.Throws<InvalidOperationException>(() => Validate("1.2.4", services: [Services("1.2.4")[0]]));
    [Fact] public void ResidualStateCannotBeAdoptedAsFresh() => Assert.Throws<InvalidOperationException>(() => PublisherTransition.Validate(Policy, "1.2.5", Sid, ProductRoot,
        [], null, true, false, Authenticate, _ => { }));

    [Theory]
    [InlineData(true)][InlineData(false)]
    public void IncompatibleAdditionalClientRequiresExplicitMigrationEvenIfDisabled(bool enabled)
    {
        var config = Config("1.2.4"); var other = config["clients"]![0]!.DeepClone(); other["clientId"] = "additional"; other["enabled"] = enabled;
        config["clients"]!.AsArray().Add(other);
        var error = Assert.Throws<ClientMigrationRequiredException>(() => Validate("1.2.4", config));
        Assert.Contains("additional", error.Message);
        Assert.DoesNotContain("Configured client:", Praetorian.Peb.Setup.SetupFailure.Describe("existing installation inspection", error));
        Assert.Contains("Configured client: additional", Praetorian.Peb.Setup.SetupFailure.ForUser("existing installation inspection", error));
    }

    [Fact]
    public void ManagedMigration_PreservesRestrictionsOperatorOtherConfigKeyAndAuditBytes()
    {
        string directory = Path.Combine(Path.GetTempPath(), "PEB-transition-state-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            var config = Config("1.2.4"); config["unknownApplicationSetting"] = "retained";
            var other = Config("1.2.5")["clients"]![0]!.DeepClone(); other["clientId"] = "compatible-other";
            config["clients"]!.AsArray().Add(other);
            byte[] original = Encoding.UTF8.GetBytes(config.ToJsonString());
            string configPath = Path.Combine(directory, "peb-config.json"); File.WriteAllBytes(configPath, original);
            string key = Path.Combine(directory, "synthetic-key.dpapi"), audit = Path.Combine(directory, "audit.jsonl");
            byte[] keyBytes = [1, 2, 3, 4], auditBytes = Encoding.UTF8.GetBytes("synthetic prior audit\n");
            File.WriteAllBytes(key, keyBytes); File.WriteAllBytes(audit, auditBytes);
            var transition = Validate("1.2.4", config);
            var prepared = ConfigDeployer.PrepareTransition(transition, configPath, null, Bridge("1.2.5"), Policy.NewPin, Policy.NewPublisher, Sid, "1.2.5.0");
            string? backup = ConfigDeployer.Commit(configPath, prepared, _ => { }); // Synthetic filesystem only; native ACL proof is deferred.
            var updated = JsonNode.Parse(File.ReadAllText(configPath))!;
            Assert.Equal(original, File.ReadAllBytes(backup!)); Assert.Equal(keyBytes, File.ReadAllBytes(key)); Assert.Equal(auditBytes, File.ReadAllBytes(audit));
            foreach (var property in config.Where(p => p.Key != "clients")) Assert.True(JsonNode.DeepEquals(property.Value, updated[property.Key]));
            Assert.True(JsonNode.DeepEquals(other, updated["clients"]![1]));
            foreach (var property in config["clients"]![0]!.AsObject().Where(p => p.Key is not ("executablePath" or "publisher" or "signingCertThumbprint" or "minVersion")))
                Assert.True(JsonNode.DeepEquals(property.Value, updated["clients"]![0]![property.Key]));
            Assert.Equal(Policy.NewPin, (string?)updated["clients"]![0]!["signingCertThumbprint"]);
            File.AppendAllText(configPath, " ");
            Assert.Throws<InvalidOperationException>(() => ConfigDeployer.PrepareTransition(transition, configPath, null, Bridge("1.2.5"), Policy.NewPin, Policy.NewPublisher, Sid, "1.2.5.0"));
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Theory]
    [InlineData("")]
    [InlineData("*")]
    [InlineData("Praetorian Systems")]
    [InlineData("E87EF92A5536300965B569816489AC8AFA571F55")]
    public void MissingMalformedOrPredecessorSuccessorPin_FailsClosed(string pin) =>
        Assert.Throws<InvalidOperationException>(() => (Policy with { OldPin = PublisherPolicy.PredecessorPin, NewPin = pin }).RequireBound());

    [Fact]
    public void ProductionPolicyBindsExactlyTheAuthenticatedSuccessor()
    {
        TransitionPolicy policy = PublisherPolicy.Production();
        Assert.Equal("E87EF92A5536300965B569816489AC8AFA571F55", policy.OldPin);
        Assert.Equal("Praetorian Systems PEB Code Signing 01", policy.OldPublisher);
        Assert.Equal("E93868E599F24467A106AE9F5108CFB2BAB55D6E", policy.NewPin);
        Assert.Equal("Praetorian Systems", policy.NewPublisher);
        Assert.Equal(Praetorian.Peb.Setup.SetupPolicy.Signer, policy.NewPin);
    }

    [Theory]
    [InlineData("--verify-release")]
    [InlineData("--uninstall")]
    [InlineData("--uninstall-ui")]
    [InlineData("--uninstall-confirmed")]
    public async Task DirectInstallerCannotBypassUnsignedReleaseAuthentication(string argument)
    {
        // Run only the unsigned test assembly. These entry paths authenticate the release
        // before elevation/service discovery or any mutation. Never invoke install or a published image.
        string dll = typeof(ProductionConfigValidator).Assembly.Location;
        var start = new ProcessStartInfo(System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"))
        { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        start.ArgumentList.Add(dll); start.ArgumentList.Add(argument);
        using var process = Process.Start(start)!;
        string error = await process.StandardError.ReadToEndAsync(); await process.WaitForExitAsync();
        Assert.Equal(1, process.ExitCode); Assert.Contains("Release verification failed", error);
    }
}
