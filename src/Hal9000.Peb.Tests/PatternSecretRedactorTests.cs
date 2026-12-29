using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>Design §14 target: "PatternSecretRedactor" (review #9) — secrets must never reach
/// audit.jsonl, the Event Log, or ETW in plaintext, while still leaving enough of a fingerprint
/// (an 8-hex SHA-256 prefix) for forensic correlation across entries.</summary>
public sealed class PatternSecretRedactorTests
{
    private readonly PatternSecretRedactor _redactor = new();

    [Theory]
    [InlineData("--password")]
    [InlineData("-p")]
    [InlineData("/password")]
    [InlineData("--secret")]
    [InlineData("--client-secret")]
    [InlineData("--token")]
    [InlineData("--api-key")]
    [InlineData("--private-key")]
    [InlineData("--connection-string")]
    public void RedactArguments_MasksTheValueFollowingAKnownSecretFlag(string flag)
    {
        var result = _redactor.RedactArguments([flag, "hunter2"]);

        Assert.Equal(flag, result[0]);
        Assert.StartsWith("****:", result[1]);
        Assert.DoesNotContain("hunter2", result[1]);
    }

    [Fact]
    public void RedactArguments_LeavesNonSecretFlagsAndValuesUntouched()
    {
        var result = _redactor.RedactArguments(["--verbose", "--output", "C:\\logs"]);

        Assert.Equal(new[] { "--verbose", "--output", "C:\\logs" }, result.ToArray());
    }

    [Fact]
    public void RedactArguments_EmptyList_ReturnsEmptyList()
    {
        Assert.Empty(_redactor.RedactArguments([]));
    }

    [Fact]
    public void RedactArguments_SecretFlagAsLastArgument_DoesNotThrow()
    {
        // No value follows the flag — must not index out of range.
        var result = _redactor.RedactArguments(["--password"]);
        Assert.Single(result);
    }

    [Fact]
    public void RedactArguments_SameSecretValue_ProducesTheSameRedactedFingerprint()
    {
        // Forensic correlation depends on this: the same secret used twice must redact to the
        // same "****:<hash>" token so an analyst can tell "same credential" without seeing it.
        var first = _redactor.RedactArguments(["--password", "hunter2"]);
        var second = _redactor.RedactArguments(["--password", "hunter2"]);

        Assert.Equal(first[1], second[1]);
    }

    [Fact]
    public void RedactArguments_DifferentSecretValues_ProduceDifferentFingerprints()
    {
        var a = _redactor.RedactArguments(["--password", "hunter2"]);
        var b = _redactor.RedactArguments(["--password", "correct-horse-battery-staple"]);

        Assert.NotEqual(a[1], b[1]);
    }

    [Theory]
    [InlineData("password=hunter2", "password")]
    [InlineData("secret:topsecretvalue", "secret")]
    [InlineData("apikey=AKIA1234567890", "apikey")]
    [InlineData("connectionstring=Server=x;Password=y", "connectionstring")]
    public void RedactText_MasksInlineKeyValuePairs(string input, string key)
    {
        string result = _redactor.RedactText(input);

        Assert.Contains(key, result, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("****:", result);
    }

    [Fact]
    public void RedactText_MasksBearerTokens()
    {
        string result = _redactor.RedactText("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");

        Assert.Contains("Bearer ****:", result);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", result);
    }

    [Fact]
    public void RedactText_LeavesOrdinaryTextUnchanged()
    {
        string text = "Deployment completed successfully in 4.2 seconds.";
        Assert.Equal(text, _redactor.RedactText(text));
    }

    [Fact]
    public void RedactText_NullOrEmpty_ReturnsAsIs()
    {
        Assert.Equal(string.Empty, _redactor.RedactText(string.Empty));
    }

    [Fact]
    public void RedactText_MultipleSecretsInOneString_AreAllMasked()
    {
        string result = _redactor.RedactText("password=abc123 token=xyz789");

        Assert.DoesNotContain("abc123", result);
        Assert.DoesNotContain("xyz789", result);
    }
}
