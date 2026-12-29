using Hal9000.Peb.Contracts;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Phase 7 open item #3 ("no automated tests for the bridge itself"): CliOptions.Parse is pure
/// logic with no Win32/pipe dependency, so it's cheap to cover directly rather than only via live
/// manual runs. Uses InternalsVisibleTo from Hal9000.Peb.ClaudeCodeBridge (see its .csproj).
/// </summary>
public sealed class CliOptionsTests
{
    private static string[] MinimalValidArgs(params string[] extra) =>
    [
        "--runner", "cmd",
        "--exe", @"C:\Windows\System32\cmd.exe",
        "--reason", "test",
        .. extra
    ];

    [Fact]
    public void Parse_MinimalValidArgs_Succeeds()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs());

        Assert.NotNull(options);
        Assert.Equal("claude-code-bridge", options!.ClientId);
        Assert.Equal(RunnerKind.Cmd, options.Runner);
        Assert.Equal(@"C:\Windows\System32\cmd.exe", options.Executable);
        Assert.Equal("test", options.Reason);
        Assert.Equal(Environment.CurrentDirectory, options.WorkingDirectory);
        Assert.Empty(options.Arguments);
        Assert.False(options.Preview);
    }

    [Theory]
    [InlineData("powershell", RunnerKind.PowerShell)]
    [InlineData("windowspowershell", RunnerKind.WindowsPowerShell)]
    [InlineData("cmd", RunnerKind.Cmd)]
    [InlineData("native", RunnerKind.Native)]
    [InlineData("CMD", RunnerKind.Cmd)]
    public void Parse_RunnerFlag_IsCaseInsensitiveAndMapsToExpectedKind(string flagValue, RunnerKind expected)
    {
        CliOptions? options = CliOptions.Parse(
            ["--runner", flagValue, "--exe", "x", "--reason", "r"]);

        Assert.NotNull(options);
        Assert.Equal(expected, options!.Runner);
    }

    [Fact]
    public void Parse_UnknownRunner_ReturnsNull()
    {
        CliOptions? options = CliOptions.Parse(
            ["--runner", "not-a-real-runner", "--exe", "x", "--reason", "r"]);

        Assert.Null(options);
    }

    [Theory]
    [InlineData("--runner", "cmd")]
    [InlineData("--exe", "x")]
    [InlineData("--reason", "r")]
    public void Parse_MissingRequiredFlag_ReturnsNull(string presentFlag, string presentValue)
    {
        // Only one of the three required flag/value pairs supplied -- always missing at least one.
        CliOptions? options = CliOptions.Parse([presentFlag, presentValue]);

        Assert.Null(options);
    }

    [Fact]
    public void Parse_EmptyReason_ReturnsNull()
    {
        CliOptions? options = CliOptions.Parse(
            ["--runner", "cmd", "--exe", "x", "--reason", "   "]);

        Assert.Null(options);
    }

    [Fact]
    public void Parse_ArgFlag_IsRepeatableAndPreservesOrder()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs(
            "--arg", "/c", "--arg", "echo hello", "--arg", "&& echo two"));

        Assert.NotNull(options);
        Assert.Equal(["/c", "echo hello", "&& echo two"], options!.Arguments);
    }

    [Fact]
    public void Parse_ClientIdFlag_OverridesDefault()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs("--client-id", "demo-client"));

        Assert.NotNull(options);
        Assert.Equal("demo-client", options!.ClientId);
    }

    [Fact]
    public void Parse_CwdFlag_OverridesDefault()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs("--cwd", @"C:\Some\Dir"));

        Assert.NotNull(options);
        Assert.Equal(@"C:\Some\Dir", options!.WorkingDirectory);
    }

    [Fact]
    public void Parse_PreviewFlag_SetsPreviewTrue()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs("--preview"));

        Assert.NotNull(options);
        Assert.True(options!.Preview);
    }

    [Fact]
    public void Parse_UnknownFlag_ReturnsNull()
    {
        CliOptions? options = CliOptions.Parse(MinimalValidArgs("--not-a-real-flag", "value"));

        Assert.Null(options);
    }

    [Fact]
    public void Parse_FlagMissingItsValue_ReturnsNull()
    {
        // "--reason" is the last token with no value following it.
        CliOptions? options = CliOptions.Parse(["--runner", "cmd", "--exe", "x", "--reason"]);

        Assert.Null(options);
    }

    [Fact]
    public void Parse_EmptyArgs_ReturnsNull()
    {
        Assert.Null(CliOptions.Parse([]));
    }
}
