using Hal9000.Peb.Contracts;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "descriptor hashing/immutability." The descriptor hash is the fingerprint
/// approval is granted against (review #3) and Dispatch re-checks before executing (review #5) —
/// it must be deterministic, must change whenever anything an operator would care about changes,
/// and must NOT change on irrelevant reordering of unrelated fields.
/// </summary>
public sealed class CommandDescriptorTests
{
    [Fact]
    public void ComputeSha256_IsDeterministic_ForIdenticalDescriptors()
    {
        var a = TestFakes.Descriptor();
        var b = TestFakes.Descriptor();

        Assert.Equal(a.ComputeSha256(), b.ComputeSha256());
    }

    [Fact]
    public void ComputeSha256_HasExpectedFormat()
    {
        string hash = TestFakes.Descriptor().ComputeSha256();

        Assert.StartsWith("sha256:", hash);
        Assert.Equal(64, hash.Length - "sha256:".Length);
        Assert.True(hash["sha256:".Length..].All(Uri.IsHexDigit));
    }

    [Theory]
    [InlineData(nameof(ChangeExecutable))]
    [InlineData(nameof(ChangeArguments))]
    [InlineData(nameof(ChangeWorkingDirectory))]
    [InlineData(nameof(ChangeTokenMode))]
    [InlineData(nameof(ChangeReason))]
    [InlineData(nameof(ChangeRunner))]
    public void ComputeSha256_ChangesWhenAnyField_Changes(string mutatorName)
    {
        var baseline = TestFakes.Descriptor();
        var mutator = typeof(CommandDescriptorTests)
            .GetMethod(mutatorName, System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        var mutated = (CommandDescriptor)mutator.Invoke(null, [baseline])!;

        Assert.NotEqual(baseline.ComputeSha256(), mutated.ComputeSha256());
    }

    private static CommandDescriptor ChangeExecutable(CommandDescriptor d) => d with { Executable = "powershell.exe" };
    private static CommandDescriptor ChangeArguments(CommandDescriptor d) => d with { Arguments = new[] { "/c", "echo bye" } };
    private static CommandDescriptor ChangeWorkingDirectory(CommandDescriptor d) => d with { WorkingDirectory = @"C:\" };
    private static CommandDescriptor ChangeTokenMode(CommandDescriptor d) => d with { TokenMode = TokenMode.LocalSystem };
    private static CommandDescriptor ChangeReason(CommandDescriptor d) => d with { Reason = "a different reason" };
    private static CommandDescriptor ChangeRunner(CommandDescriptor d) => d with { Runner = RunnerKind.PowerShell };

    [Fact]
    public void ComputeSha256_IsSensitiveToArgumentOrder()
    {
        var a = TestFakes.Descriptor(arguments: new[] { "/c", "one", "two" });
        var b = TestFakes.Descriptor(arguments: new[] { "/c", "two", "one" });

        Assert.NotEqual(a.ComputeSha256(), b.ComputeSha256());
    }

    [Fact]
    public void Record_With_ProducesANewImmutableInstance_OriginalUnchanged()
    {
        var original = TestFakes.Descriptor(executable: "cmd.exe");
        var changed = original with { Executable = "powershell.exe" };

        Assert.Equal("cmd.exe", original.Executable);
        Assert.Equal("powershell.exe", changed.Executable);
        Assert.NotEqual(original.ComputeSha256(), changed.ComputeSha256());
    }

    [Fact]
    public void IsValid_RejectsMissingExecutable()
    {
        var d = TestFakes.Descriptor() with { Executable = "" };
        Assert.False(d.IsValid(out string? error));
        Assert.NotNull(error);
    }

    [Fact]
    public void IsValid_RejectsMissingWorkingDirectory()
    {
        var d = TestFakes.Descriptor() with { WorkingDirectory = "   " };
        Assert.False(d.IsValid(out _));
    }

    [Fact]
    public void IsValid_RejectsMissingReason_MandatoryJustification()
    {
        // Review #4: justification is mandatory, not optional metadata.
        var d = TestFakes.Descriptor() with { Reason = "" };
        Assert.False(d.IsValid(out string? error));
        Assert.Contains("justification", error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void IsValid_AcceptsAWellFormedDescriptor()
    {
        Assert.True(TestFakes.Descriptor().IsValid(out string? error));
        Assert.Null(error);
    }
}
