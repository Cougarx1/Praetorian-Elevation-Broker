using Praetorian.Peb.Setup;
using Xunit;

namespace Hal9000.Peb.Tests;

public sealed class SetupPreTrustGuidanceTests
{
    [Theory]
    [InlineData("setup")][InlineData("payload")][InlineData("transition")][InlineData("root")][InlineData("issuer")]
    public void RefusalKeepsItsProductionStageAndStopsLaterInspection(string failure)
    {
        string stage = "";
        string[] order = ["setup", "payload", "transition", "root", "issuer"];
        var calls = new List<string>();
        var refusal = new InvalidOperationException("sensitive synthetic detail");
        bool Check(string operation)
        {
            calls.Add(operation);
            if (failure == operation) throw refusal;
            return false;
        }
        Assert.Same(refusal, Assert.Throws<InvalidOperationException>(() => SetupEngine.InspectBeforeTrust(
            value => stage = value, () => Check("setup"), () => Check("payload"), () => Check("transition"),
            () => Check("root"), () => Check("issuer"))));
        Assert.Equal(order.Take(Array.IndexOf(order, failure) + 1), calls);
        Assert.Equal(failure == "transition" ? "existing installation inspection" : "existing installation and trust inspection", stage);
        string ui = SetupFailure.ForUser(stage, refusal);
        Assert.Contains(failure == "transition" ? "existing PEB installation" : "Certificate or release verification", ui);
        Assert.DoesNotContain(refusal.Message, ui + SetupFailure.Describe(stage, refusal));
    }

    [Theory]
    [InlineData(false, false)][InlineData(false, true)][InlineData(true, false)][InlineData(true, true)]
    public void CompleteInspectionPreservesOrderingAndChecksBothStores(bool root, bool issuer)
    {
        var calls = new List<string>();
        bool needsTrust = SetupEngine.InspectBeforeTrust(_ => { }, () => calls.Add("setup"), () => calls.Add("payload"),
            () => calls.Add("transition"), () => { calls.Add("root"); return root; }, () => { calls.Add("issuer"); return issuer; });
        Assert.Equal(new[] { "setup", "payload", "transition", "root", "issuer" }, calls);
        Assert.Equal(!root || !issuer, needsTrust);
    }
}
