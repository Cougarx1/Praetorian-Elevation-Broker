using Hal9000.Peb.Client;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class BrokerIdentityVerifierTests
{
    [Fact]
    public void ProductionAuthentication_IsTheClientDefault()
    {
        var constructor = typeof(PebClient).GetConstructors().Single();
        object? defaultValue = constructor.GetParameters()[1].DefaultValue;
        Assert.Equal(BrokerAuthenticationMode.ProductionRequired, defaultValue);
    }

    [Fact]
    public void ProductionCorePath_MustBeExactFileUnderProtectedProductRoot()
    {
        string productRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB", "1.1.0");
        Assert.True(BrokerIdentityVerifier.IsExpectedProductionCorePath(
            Path.Combine(productRoot, "Hal9000.Peb.Core.exe")));
        Assert.False(BrokerIdentityVerifier.IsExpectedProductionCorePath(
            Path.Combine(productRoot, "Hal9000.Peb.Helper.exe")));
        Assert.False(BrokerIdentityVerifier.IsExpectedProductionCorePath(
            Path.Combine(Path.GetTempPath(), "HAL9000PEB", "Hal9000.Peb.Core.exe")));
    }
}
