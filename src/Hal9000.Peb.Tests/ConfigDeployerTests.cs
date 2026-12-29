using System.Text.Json.Nodes;
using Hal9000.Peb.Installer;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ConfigDeployerTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "PebConfigTests-" + Guid.NewGuid().ToString("N"));
    private string Config => Path.Combine(_directory, "peb-config.json");
    private string Template => Path.Combine(_directory, "template.json");
    private const string Sid = "S-1-5-21-100-200-300-1001";
    private const string Bridge = @"C:\Program Files\HAL9000PEB\1.1.5\Hal9000.Peb.ClaudeCodeBridge.exe";
    public ConfigDeployerTests()
    {
        Directory.CreateDirectory(_directory);
        File.WriteAllText(Template, """{"mode":"production","auditDirectory":"C:\\ProgramData\\HAL9000PEB","clients":[]}""");
    }
    private ConfigDeployer.PreparedConfig Prepare() => ConfigDeployer.Prepare(Config, Template, Bridge,
        new string('A', 40), "PEB signer", Sid, "1.1.5.0");
    private JsonObject Existing()
    {
        JsonObject root = JsonNode.Parse(Prepare().Json)!.AsObject();
        root["clients"]![0]!["executablePath"] = Bridge.Replace("1.1.5", "1.1.4", StringComparison.Ordinal);
        root["clients"]![0]!["minVersion"] = "1.1.4.0";
        return root;
    }

    [Fact]
    public void FreshInstall_CreatesMachineSpecificSignedClientWithProtectionBeforeWriting()
    {
        var plan = Prepare();
        Assert.False(File.Exists(Config));
        int protectedFiles = 0;
        string? backup = ConfigDeployer.Commit(Config, plan, path => { Assert.Empty(File.ReadAllBytes(path)); protectedFiles++; });
        Assert.Null(backup);
        Assert.Equal(1, protectedFiles);
        JsonNode client = JsonNode.Parse(File.ReadAllText(Config))!["clients"]![0]!;
        Assert.Equal(Bridge, (string?)client["executablePath"]);
        Assert.Equal(Sid, (string?)client["allowedUserSid"]);
        Assert.Equal(new string('A', 40), (string?)client["signingCertThumbprint"]);
    }

    [Fact]
    public void Upgrade_PreservesCustomSettingsAndClientRestrictionsAndProtectedOriginal()
    {
        JsonObject existing = Existing();
        existing["auditDirectory"] = @"D:\Operator Audit";
        existing["defaults"] = new JsonObject { ["timeoutSeconds"] = 75, ["maxOutputBytes"] = 2048 };
        existing["approvalQueue"] = new JsonObject { ["maxWaitMinutes"] = 20, ["pollIntervalSeconds"] = 5 };
        existing["rateLimit"] = new JsonObject { ["enabled"] = true, ["burstSize"] = 3 };
        existing["operatorNote"] = "retain unknown fields";
        existing["clients"]![0]!["friendlyName"] = "Restricted bridge";
        existing["clients"]![0]!["capabilities"] = new JsonArray("preview", "native");
        var other = existing["clients"]![0]!.DeepClone();
        other["clientId"] = "other-signed-client";
        existing["clients"]!.AsArray().Add(other);
        string original = existing.ToJsonString();
        File.WriteAllText(Config, original);
        var plan = Prepare();
        Assert.Equal(original, File.ReadAllText(Config));
        var protectedPaths = new List<string>();
        string? backup = ConfigDeployer.Commit(Config, plan, path => { Assert.Empty(File.ReadAllBytes(path)); protectedPaths.Add(path); });
        Assert.NotNull(backup);
        Assert.Equal(original, File.ReadAllText(backup));
        Assert.Contains(backup, protectedPaths);
        JsonObject updated = JsonNode.Parse(File.ReadAllText(Config))!.AsObject();
        foreach (string property in new[] { "auditDirectory", "defaults", "approvalQueue", "rateLimit", "operatorNote" })
            Assert.True(JsonNode.DeepEquals(existing[property], updated[property]));
        Assert.True(JsonNode.DeepEquals(other, updated["clients"]![1]));
        Assert.True(JsonNode.DeepEquals(existing["clients"]![0]!["capabilities"], updated["clients"]![0]!["capabilities"]));
        Assert.Equal("Restricted bridge", (string?)updated["clients"]![0]!["friendlyName"]);
        Assert.Equal(Bridge, (string?)updated["clients"]![0]!["executablePath"]);
        Assert.Equal("1.1.5.0", (string?)updated["clients"]![0]!["minVersion"]);
    }

    [Theory]
    [InlineData("mode", "development")]
    [InlineData("enableSecretRedaction", "false")]
    [InlineData("enableEventLog", "false")]
    [InlineData("clients", "null")]
    [InlineData("defaults", "null")]
    [InlineData("rateLimit", "{\"enabled\":false}")]
    public void InvalidProductionSettings_AreRejectedWithoutChangingOriginal(string property, string value)
    {
        JsonObject existing = Existing();
        existing[property] = property == "mode" ? JsonValue.Create(value) : JsonNode.Parse(value);
        string original = existing.ToJsonString();
        File.WriteAllText(Config, original);
        Assert.ThrowsAny<Exception>(() => Prepare());
        Assert.Equal(original, File.ReadAllText(Config));
        Assert.Empty(Directory.GetFiles(_directory, "*.preupgrade-*"));
    }

    [Theory]
    [InlineData("executablePath", "*")]
    [InlineData("signingCertThumbprint", "DEV")]
    [InlineData("allowedUserSid", "not-a-sid")]
    [InlineData("minVersion", "bad-version")]
    public void InvalidExistingManagedClient_IsNotSilentlyRepaired(string property, string value)
    {
        JsonObject existing = Existing();
        existing["clients"]![0]![property] = value;
        File.WriteAllText(Config, existing.ToJsonString());
        Assert.Contains("incompatible", Assert.Throws<InvalidOperationException>(() => Prepare()).Message);
    }

    [Fact]
    public void CaseInsensitiveConfiguration_UpdatesExistingManagedClientWithoutDuplicates()
    {
        string existing = Existing().ToJsonString().Replace("\"clients\"", "\"Clients\"", StringComparison.Ordinal)
            .Replace("\"executablePath\"", "\"ExecutablePath\"", StringComparison.Ordinal);
        File.WriteAllText(Config, existing);
        JsonObject updated = JsonNode.Parse(Prepare().Json)!.AsObject();
        Assert.Single(updated["Clients"]!.AsArray());
        Assert.Equal(Bridge, (string?)updated["Clients"]![0]!["ExecutablePath"]);
    }

    [Fact]
    public void ExistingStricterMinimumVersion_IsNotLowered()
    {
        JsonObject existing = Existing();
        existing["clients"]![0]!["minVersion"] = "2.0.0.0";
        File.WriteAllText(Config, existing.ToJsonString());
        Assert.Contains("minimum version", Assert.Throws<InvalidOperationException>(() => Prepare()).Message);
    }

    [Fact]
    public void MalformedJson_ReportsActualErrorAndPreservesBytes()
    {
        File.WriteAllText(Config, "{broken");
        Assert.Contains("incompatible", Assert.Throws<InvalidOperationException>(() => Prepare()).Message);
        Assert.Equal("{broken", File.ReadAllText(Config));
    }

    [Fact]
    public void ConcurrentOperatorEdit_IsNotOverwritten()
    {
        File.WriteAllText(Config, Existing().ToJsonString());
        var plan = Prepare();
        File.AppendAllText(Config, " ");
        string updated = File.ReadAllText(Config);
        Assert.Throws<InvalidOperationException>(() => ConfigDeployer.Commit(Config, plan, _ => { }));
        Assert.Equal(updated, File.ReadAllText(Config));
    }

    [Fact]
    public void BackupProtectionFailure_LeavesOriginalUntouched()
    {
        string original = Existing().ToJsonString();
        File.WriteAllText(Config, original);
        Assert.Throws<IOException>(() => ConfigDeployer.Commit(Config, Prepare(), _ => throw new IOException("ACL failed")));
        Assert.Equal(original, File.ReadAllText(Config));
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);
}
