using System.Runtime.InteropServices;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Core;

/// <summary>
/// Resolves the image path of a connecting client process for <see cref="ClientIdentityVerifier"/>.
/// Two implementations, chosen the same way Core already chooses its approval/executor path
/// (<see cref="HelperClient.IsAvailable"/>): resolve locally when Core has the rights to (same-user
/// dev mode), delegate to the Helper when it doesn't (Core running under its virtual service
/// account, production).
/// </summary>
public interface IClientImageResolver
{
    Task<string?> ResolveImagePathAsync(uint processId, CancellationToken cancellationToken);
}

/// <summary>
/// Resolves the image path in-process via <c>OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)</c> +
/// <c>QueryFullProcessImageName</c>. Works whenever Core's own token has query rights on the
/// target — i.e. same-user dev/test runs, where Core and the AI client share an owner SID and the
/// default process DACL already grants that owner query rights.
/// </summary>
internal sealed class LocalImageResolver : IClientImageResolver
{
    public Task<string?> ResolveImagePathAsync(uint processId, CancellationToken cancellationToken)
        => Task.FromResult(NativeMethods.TryGetImagePath(processId, out string? path) ? path : null);
}

/// <summary>
/// Delegates image-path resolution to the Helper over the control pipe (<see
/// cref="ResolveClientImageCommand"/>). Required when Core runs under its least-privileged
/// virtual service account (design §6.1): it has no SeDebugPrivilege and the client process
/// belongs to a different logon session (the interactive user), so Core's own <c>OpenProcess</c>
/// call is denied regardless of which access mask it asks for — only LocalSystem (the Helper)
/// has the reach. Core still makes every policy decision; the Helper only answers "what is pid X".
/// </summary>
internal sealed class HelperImageResolver : IClientImageResolver
{
    private readonly HelperClient _helper;

    internal HelperImageResolver(HelperClient helper) => _helper = helper;

    public async Task<string?> ResolveImagePathAsync(uint processId, CancellationToken cancellationToken)
    {
        var cmd = new ResolveClientImageCommand
        {
            RequestId = Guid.NewGuid(),
            ProcessId = processId
        };

        HelperResult result = await _helper.SendCommandAsync(cmd, null, cancellationToken)
            .ConfigureAwait(false);

        return result.Success ? result.ImagePath : null;
    }
}
