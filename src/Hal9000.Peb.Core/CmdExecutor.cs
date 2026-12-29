using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Stateless executor for cmd.exe.
/// The request's <see cref="CommandDescriptor.Executable"/> is expected to be the full path to
/// cmd.exe (e.g. <c>C:\Windows\System32\cmd.exe</c>); arguments are passed verbatim.
/// </summary>
internal sealed class CmdExecutor : ProcessExecutorBase
{
    public override RunnerKind Runner => RunnerKind.Cmd;

    protected override string ResolveExecutable(CommandDescriptor descriptor)
        => descriptor.Executable;

    protected override IReadOnlyList<string> ResolveArguments(CommandDescriptor descriptor)
        => descriptor.Arguments;
}
