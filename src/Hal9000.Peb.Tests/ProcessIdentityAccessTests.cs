using System.Security.AccessControl;
using System.Security.Principal;
using Hal9000.Peb.Windows;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class ProcessIdentityAccessTests
{
    private static readonly SecurityIdentifier Peer = new("S-1-5-21-1-2-3-1001");

    [Fact]
    public void Grant_PreservesExistingAcesAndAddsOnlyPeerQueryLimitedAccess()
    {
        var sd = new RawSecurityDescriptor("O:SYG:SYD:(A;;GA;;;SY)(A;;0x121411;;;BA)");
        ProcessIdentityAccess.AddQueryAccess(sd, Peer);
        Assert.Equal(3, sd.DiscretionaryAcl!.Count);
        Assert.Equal(0x10000000, ((CommonAce)sd.DiscretionaryAcl[0]).AccessMask);
        Assert.Equal(0x121411, ((CommonAce)sd.DiscretionaryAcl[1]).AccessMask);
        var ace = Assert.IsType<CommonAce>(sd.DiscretionaryAcl[2]);
        Assert.Equal(Peer, ace.SecurityIdentifier);
        Assert.Equal(0x1000, ace.AccessMask);
        Assert.Equal(AceQualifier.AccessAllowed, ace.AceQualifier);
        Assert.Equal(AceFlags.None, ace.AceFlags);
        Assert.Equal("S-1-5-18", sd.Owner!.Value);
    }

    [Fact]
    public void Grant_IsIdempotentAndPreservesExplicitDeny()
    {
        var sd = new RawSecurityDescriptor("D:(D;;0x20;;;WD)(A;;GA;;;SY)");
        ProcessIdentityAccess.AddQueryAccess(sd, Peer);
        string first = sd.GetSddlForm(AccessControlSections.Access);
        ProcessIdentityAccess.AddQueryAccess(sd, Peer);
        Assert.Equal(first, sd.GetSddlForm(AccessControlSections.Access));
        Assert.Equal(AceQualifier.AccessDenied, ((CommonAce)sd.DiscretionaryAcl![0]).AceQualifier);
    }

    [Theory]
    [InlineData("O:SYG:SY")]
    [InlineData("D:")]
    public void Grant_RejectsMissingOrEmptyDacl(string sddl)
        => Assert.Throws<InvalidOperationException>(() =>
            ProcessIdentityAccess.AddQueryAccess(new RawSecurityDescriptor(sddl), Peer));

    [Fact]
    public void Grant_InsertsExplicitAceBeforeInheritedAces()
    {
        var sd = new RawSecurityDescriptor("D:(A;ID;GA;;;SY)");
        ProcessIdentityAccess.AddQueryAccess(sd, Peer);
        Assert.Equal(Peer, ((CommonAce)sd.DiscretionaryAcl![0]).SecurityIdentifier);
        Assert.Equal(AceFlags.Inherited, sd.DiscretionaryAcl[1].AceFlags);
    }

    [Fact]
    public void CurrentProcess_ReadWriteAndReadbackWorksForExistingOwnerAccess()
    {
        // The current test owner already has full access; exercises native plumbing without
        // granting another identity permissions on the test runner.
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        ProcessIdentityAccess.GrantQueryAccess(new[] { identity.User! });
    }
}
