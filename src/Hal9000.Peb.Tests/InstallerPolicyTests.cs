using Hal9000.Peb.Installer;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class InstallerPolicyTests
{
    [Fact]
    public void ProductionInstall_RequiresExactOperatorSid()
    {
        Assert.Throws<ArgumentException>(() => InstallerOptions.Parse(["--production"]));
        InstallerOptions options = InstallerOptions.Parse(
            ["--production", "--allowed-user-sid", "S-1-5-21-100-200-300-1001"]);
        Assert.Equal("S-1-5-21-100-200-300-1001", options.AllowedUserSid!.Value);
    }

    [Fact]
    public void DevelopmentAndUnknownInstallerSwitches_AreRejected()
    {
        Assert.Throws<ArgumentException>(() => InstallerOptions.Parse(["--development"]));
        Assert.Throws<ArgumentException>(() => InstallerOptions.Parse(["--password", "secret"]));
    }

    [Fact]
    public void ProductionTemplate_HasNoDevelopmentRegistration()
    {
        string repoRoot = FindRepositoryRoot();
        string json = File.ReadAllText(Path.Combine(repoRoot, "internal-build", "peb-config.template.json"));
        Assert.Contains("\"mode\": \"production\"", json, StringComparison.Ordinal);
        Assert.DoesNotContain("DEV", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("demo-client", json, StringComparison.OrdinalIgnoreCase);
    }

    private static string FindRepositoryRoot()
    {
        DirectoryInfo? cursor = new(AppContext.BaseDirectory);
        while (cursor is not null && !File.Exists(Path.Combine(cursor.FullName, "HAL9000.PEB.sln")))
            cursor = cursor.Parent;
        return cursor?.FullName ?? throw new DirectoryNotFoundException("Repository root not found.");
    }
}
