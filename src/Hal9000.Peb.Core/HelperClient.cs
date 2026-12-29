using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Core;

/// <summary>
/// Sends commands to the Helper over the control pipe and receives responses.
/// <para>
/// Each call opens a fresh per-request <see cref="NamedPipeClientStream"/> connection:
/// one command out, zero or more <see cref="HelperOutputChunk"/> messages in, one terminal
/// <see cref="HelperResult"/> in. This keeps the protocol simple and avoids multiplexing.
/// </para>
/// <para>
/// Use <see cref="IsAvailable"/> to cheaply check whether the Helper is listening before
/// deciding which execution path to take at startup.
/// </para>
/// </summary>
internal sealed class HelperClient
{
    private readonly bool _requireProductionIdentity;

    internal HelperClient(bool requireProductionIdentity)
    {
        _requireProductionIdentity = requireProductionIdentity;
    }

    /// <summary>
    /// Returns <see langword="true"/> if the Helper's control pipe is currently listening.
    /// Uses <see cref="File.Exists"/> on the UNC named-pipe path — no connection required.
    /// </summary>
    internal static bool IsAvailable()
        => File.Exists($@"\\.\pipe\{PebProtocol.ControlPipeName}");

    /// <summary>Authenticates the process serving the Helper pipe without sending a command.</summary>
    internal async Task VerifyIdentityAsync(CancellationToken cancellationToken)
    {
        using var pipe = CreatePipe();
        await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
        VerifyConnectedPipe(pipe);
    }

    /// <summary>
    /// Connects to the Helper, sends <paramref name="cmd"/>, receives and delivers any
    /// <see cref="HelperOutputChunk"/> messages to <paramref name="onChunk"/>, and returns
    /// the terminal <see cref="HelperResult"/>.
    /// </summary>
    /// <param name="cmd">The control command to send.</param>
    /// <param name="onChunk">
    /// Async callback for each streaming output chunk; <see langword="null"/> if not needed
    /// (e.g. approval commands produce no output chunks).
    /// </param>
    /// <param name="cancellationToken">Propagates shutdown.</param>
    internal async Task<HelperResult> SendCommandAsync(
        ControlMessage                                      cmd,
        Func<HelperOutputChunk, CancellationToken, Task>?  onChunk,
        CancellationToken                                   cancellationToken)
    {
        using var pipe = CreatePipe();

        await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
        VerifyConnectedPipe(pipe);
        await ControlChannel.WriteAsync(pipe, cmd, cancellationToken).ConfigureAwait(false);

        while (true)
        {
            ControlMessage? msg = await ControlChannel
                .ReadAsync(pipe, cancellationToken).ConfigureAwait(false);

            switch (msg)
            {
                case HelperOutputChunk chunk:
                    if (onChunk is not null)
                        await onChunk(chunk, cancellationToken).ConfigureAwait(false);
                    break;

                case HelperResult result:
                    return result;

                case null:
                    throw new EndOfStreamException(
                        $"Helper closed the control pipe without returning a HelperResult " +
                        $"(command: {cmd.GetType().Name}).");

                default:
                    throw new InvalidOperationException(
                        $"Unexpected message from Helper: {msg.GetType().Name}");
            }
        }
    }

    private static NamedPipeClientStream CreatePipe() => new(
        ".",
        PebProtocol.ControlPipeName,
        PipeDirection.InOut,
        PipeOptions.Asynchronous);

    private void VerifyConnectedPipe(NamedPipeClientStream pipe)
    {
        if (_requireProductionIdentity)
            HelperServerIdentityVerifier.Verify(pipe);
    }
}
