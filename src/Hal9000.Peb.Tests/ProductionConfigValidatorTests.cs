using Hal9000.Peb.Contracts;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ProductionConfigValidatorTests
{
    private static PebConfig Valid() => new()
    {
        Mode = "production",
        EnableSecretRedaction = true,
        EnableEventLog = true,
        EnableEtw = true,
        Clients =
        [
            new ClientRegistration
            {
                ClientId = "codex-bridge",
                FriendlyName = "Codex Bridge",
                ExecutablePath = @"C:\Program Files\HAL9000PEB\1.1.0\Hal9000.Peb.ClaudeCodeBridge.exe",
                Publisher = "HAL9000 PEB",
                AllowedUserSid = "S-1-5-21-100-200-300-1001",
                SigningCertThumbprint = new string('A', 40),
                Capabilities = [PebCapabilities.Preview, PebCapabilities.Native],
                MinVersion = "1.1.0.0",
                Enabled = true
            }
        ]
    };

    [Fact]
    public void ValidProductionConfiguration_Passes() => ProductionConfigValidator.ValidateOrThrow(Valid());

    [Theory]
    [InlineData("DEV", @"C:\Program Files\HAL9000PEB\bridge.exe")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "*")]
    public void DevelopmentIdentityBypasses_AreRejected(string thumbprint, string path)
    {
        PebConfig cfg = Valid();
        cfg.Clients[0] = cfg.Clients[0] with
            { SigningCertThumbprint = thumbprint, ExecutablePath = path };
        Assert.Contains("PRODUCTION_CONFIG_POLICY_VIOLATION",
            Assert.Throws<InvalidOperationException>(() => ProductionConfigValidator.ValidateOrThrow(cfg)).Message);
    }

    [Fact]
    public void EmptyClientFallback_IsRejected()
    {
        PebConfig cfg = Valid();
        cfg.Clients.Clear();
        Assert.Throws<InvalidOperationException>(() => ProductionConfigValidator.ValidateOrThrow(cfg));
    }

    [Fact]
    public void MissingSidOrDisabledRedaction_IsRejected()
    {
        PebConfig cfg = Valid();
        cfg.EnableSecretRedaction = false;
        cfg.Clients[0] = cfg.Clients[0] with { AllowedUserSid = null };
        string message = Assert.Throws<InvalidOperationException>(
            () => ProductionConfigValidator.ValidateOrThrow(cfg)).Message;
        Assert.Contains("redaction", message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("user SID", message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DisabledDevelopmentRegistration_IsStillRejectedAndCannotSatisfyEnabledClientGate()
    {
        PebConfig cfg = Valid();
        cfg.Clients[0] = cfg.Clients[0] with
        {
            Enabled = false,
            ExecutablePath = "*",
            SigningCertThumbprint = "DEV"
        };
        string message = Assert.Throws<InvalidOperationException>(
            () => ProductionConfigValidator.ValidateOrThrow(cfg)).Message;
        Assert.Contains("enabled production client", message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("exact absolute", message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("thumbprint", message, StringComparison.OrdinalIgnoreCase);
    }
}
