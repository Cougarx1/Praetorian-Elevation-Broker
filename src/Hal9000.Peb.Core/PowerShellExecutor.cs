using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Stateless executor for PowerShell 7+ (pwsh.exe) and Windows PowerShell 5.1 (powershell.exe).
/// The request's <see cref="CommandDescriptor.Executable"/> must be the full path to pwsh.exe
/// or powershell.exe; <see cref="CommandDescriptor.Arguments"/> are passed verbatim.
/// </summary>
internal sealed class PowerShellExecutor : ProcessExecutorBase
{
    public override RunnerKind Runner => RunnerKind.PowerShell;

    public override bool CanHandle(ApprovedRequest request)
        => request.Descriptor.Runner is RunnerKind.PowerShell or RunnerKind.WindowsPowerShell;

    protected override string ResolveExecutable(CommandDescriptor descriptor)
        => descriptor.Executable;

    protected override IReadOnlyList<string> ResolveArguments(CommandDescriptor descriptor)
        => descriptor.Arguments;
}
