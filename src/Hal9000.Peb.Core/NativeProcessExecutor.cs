using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Stateless executor for arbitrary native executables.
/// The request's <see cref="CommandDescriptor.Executable"/> must be an absolute path.
/// Arguments are passed verbatim via <see cref="ProcessStartInfo.ArgumentList"/>.
/// <para>
/// TOCTOU hardening (Phase 4): open the target with a deny-write share, hash it, and launch
/// from that same handle path. For Phase 2a we launch directly and trust the hash Dispatch
/// already verified against the descriptor.
/// </para>
/// </summary>
internal sealed class NativeProcessExecutor : ProcessExecutorBase
{
    public override RunnerKind Runner => RunnerKind.Native;

    protected override string ResolveExecutable(CommandDescriptor descriptor)
        => descriptor.Executable;

    protected override IReadOnlyList<string> ResolveArguments(CommandDescriptor descriptor)
        => descriptor.Arguments;
}
