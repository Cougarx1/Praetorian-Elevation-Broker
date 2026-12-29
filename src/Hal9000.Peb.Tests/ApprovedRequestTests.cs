using Hal9000.Peb.Contracts;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "ApprovedRequest signing+verification" (review #1). An ApprovedRequest is
/// the one artifact Dispatch trusts — these tests exist to prove that trust is well-founded: a
/// valid signature over an unmodified descriptor verifies, and every plausible way of tampering
/// with it after the human approved (swap the descriptor, edit the hash, forge the signature,
/// re-key) is caught.
/// </summary>
public sealed class ApprovedRequestTests
{
    private static ApprovedRequest Sign(DevSigner signer, CommandDescriptor? descriptor = null) =>
        ApprovedRequest.CreateSigned(
            requestId: Guid.NewGuid(),
            clientId: "demo-client",
            targetSessionId: 1,
            targetUserSid: "S-1-5-21-test",
            descriptor: descriptor ?? TestFakes.Descriptor(),
            nonce: Guid.NewGuid().ToString("N"),
            approver: "WORKSTATION\\test-approver",
            approvedAtUtc: DateTimeOffset.UtcNow,
            signer: signer);

    [Fact]
    public void CreateSigned_ProducesAnApprovedRequest_ThatVerifiesAgainstTheSameSigner()
    {
        using var signer = DevSigner.Create();
        var approved = Sign(signer);

        Assert.True(approved.IsTrustworthy(signer));
    }

    [Fact]
    public void CreateSigned_DescriptorHash_MatchesTheDescriptorItSigned()
    {
        var descriptor = TestFakes.Descriptor();
        using var signer = DevSigner.Create();
        var approved = Sign(signer, descriptor);

        Assert.Equal(descriptor.ComputeSha256(), approved.DescriptorHash);
    }

    [Fact]
    public void IsTrustworthy_FailsWhenVerifiedAgainstADifferentSignerKey()
    {
        using var signerA = DevSigner.Create();
        using var signerB = DevSigner.Create();
        var approved = Sign(signerA);

        Assert.False(approved.IsTrustworthy(signerB));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenTheSignatureBytesAreTampered()
    {
        using var signer = DevSigner.Create();
        var approved = Sign(signer);

        // Flip a character in the base64 signature — simulates a corrupted/forged signature.
        char[] sig = approved.Signature.ToCharArray();
        sig[0] = sig[0] == 'A' ? 'B' : 'A';
        var tampered = approved with { Signature = new string(sig) };

        Assert.False(tampered.IsTrustworthy(signer));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenTheDescriptorIsSwappedAfterSigning()
    {
        // The core threat this exists to defend against: something downstream substitutes a
        // different (more dangerous) command than the one the human actually approved.
        using var signer = DevSigner.Create();
        var approved = Sign(signer);

        var swapped = approved with
        {
            Descriptor = approved.Descriptor with { Arguments = new[] { "/c", "del /s /q C:\\" } }
        };

        Assert.False(swapped.IsTrustworthy(signer));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenDescriptorHashFieldIsForgedToMatchASwappedDescriptor()
    {
        // Even if an attacker recomputes DescriptorHash to match the swapped descriptor, the
        // signature (over the ORIGINAL hash) no longer matches — the signature is the real anchor.
        using var signer = DevSigner.Create();
        var approved = Sign(signer);

        var swappedDescriptor = approved.Descriptor with { Executable = "powershell.exe" };
        var forged = approved with
        {
            Descriptor = swappedDescriptor,
            DescriptorHash = swappedDescriptor.ComputeSha256()
        };

        Assert.False(forged.IsTrustworthy(signer));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenNonceIsAlteredAfterSigning()
    {
        using var signer = DevSigner.Create();
        var approved = Sign(signer);
        var tampered = approved with { Nonce = Guid.NewGuid().ToString("N") };

        Assert.False(tampered.IsTrustworthy(signer));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenApproverIsAlteredAfterSigning()
    {
        // Attribution integrity: nobody should be able to relabel who approved a request.
        using var signer = DevSigner.Create();
        var approved = Sign(signer);
        var tampered = approved with { Approver = "WORKSTATION\\someone-else" };

        Assert.False(tampered.IsTrustworthy(signer));
    }

    [Fact]
    public void IsTrustworthy_FailsWhenTargetSessionOrSidIsAlteredAfterSigning()
    {
        using var signer = DevSigner.Create();
        var approved = Sign(signer);
        Assert.False((approved with { TargetSessionId = approved.TargetSessionId + 1 })
            .IsTrustworthy(signer));
        Assert.False((approved with { TargetUserSid = "S-1-5-21-other" })
            .IsTrustworthy(signer));
    }

    [Fact]
    public void GetSignableBytes_BindsAllSecurityRelevantFields()
    {
        var approved = Sign(DevSigner.Create());
        string signable = System.Text.Encoding.UTF8.GetString(approved.GetSignableBytes());

        Assert.Contains(approved.RequestId.ToString("D"), signable);
        Assert.Contains(approved.ClientId, signable);
        Assert.Contains(approved.TargetSessionId.ToString(), signable);
        Assert.Contains(approved.TargetUserSid, signable);
        Assert.Contains(approved.DescriptorHash, signable);
        Assert.Contains(approved.Nonce, signable);
        Assert.Contains(approved.Approver, signable);
    }
}
