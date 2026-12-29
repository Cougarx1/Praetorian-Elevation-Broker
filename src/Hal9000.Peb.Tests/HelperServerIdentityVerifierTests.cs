using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class HelperServerIdentityVerifierTests
{
    [Fact]
    public void ExpectedHelperPath_MustBeAdjacentAndInProtectedProductRoot()
    {
        string versionRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HAL9000PEB", "1.1.0");
        string core = Path.Combine(versionRoot, "Hal9000.Peb.Core.exe");
        string helper = Path.Combine(versionRoot, "Hal9000.Peb.Helper.exe");

        Assert.True(HelperServerIdentityVerifier.IsExpectedHelperPath(core, helper, helper));
        Assert.False(HelperServerIdentityVerifier.IsExpectedHelperPath(
            core, Path.Combine(Path.GetTempPath(), "Hal9000.Peb.Helper.exe"), helper));
        Assert.False(HelperServerIdentityVerifier.IsExpectedHelperPath(
            core, Path.Combine(versionRoot, "copy", "Hal9000.Peb.Helper.exe"), helper));
    }
}
