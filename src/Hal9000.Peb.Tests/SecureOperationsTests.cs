using System.Security;
using Hal9000.Peb.SecureOperations;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SecureOperationsTests
{
    [Theory]
    [InlineData("AlexandriaMedicalCustodian", true)]
    [InlineData("valid-user", true)]
    [InlineData("bad/user", false)]
    [InlineData("bad@user", false)]
    [InlineData("", false)]
    public void AccountNameValidation_IsStrict(string name, bool expected)
        => Assert.Equal(expected, LocalAccountProvisioner.IsValidAccountName(name));

    [Fact]
    public void Options_CreateUser_ContainsNoPasswordFieldOrValue()
    {
        bool ok = SecureOperationOptions.TryParse(
            ["--operation", "create-local-user", "--account-name", "AlexandriaMedicalCustodian"],
            out SecureOperationOptions? options, out string error);
        Assert.True(ok, error);
        Assert.Equal("AlexandriaMedicalCustodian", options!.AccountName);
        Assert.DoesNotContain("password", string.Join('|', options.GetType().GetProperties().Select(p => p.Name)),
            StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Options_RejectsAnyUnrecognizedArgument_IncludingPasswordArguments()
    {
        Assert.False(SecureOperationOptions.TryParse(
            ["--operation", "create-local-user", "--account-name", "test", "--password", "secret"],
            out _, out _));
    }

    [Fact]
    public void SecureEquals_DetectsMatchAndMismatch()
    {
        using SecureString a = Build("correct horse");
        using SecureString b = Build("correct horse");
        using SecureString c = Build("wrong battery");
        Assert.True(LocalAccountProvisioner.SecureEquals(a, b));
        Assert.False(LocalAccountProvisioner.SecureEquals(a, c));
    }

    private static SecureString Build(string value)
    {
        var result = new SecureString();
        foreach (char c in value) result.AppendChar(c);
        result.MakeReadOnly();
        return result;
    }
}
