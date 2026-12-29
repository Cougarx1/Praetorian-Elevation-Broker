using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Helper;

/// <summary>
/// Accepts connections on the control pipe <c>HAL9000.PEB.Control</c> and dispatches each
/// connection to the appropriate handler. Each connection carries exactly one command and one
/// terminal result (with optional intermediate <see cref="HelperOutputChunk"/> messages before
/// the <see cref="HelperResult"/>).
/// <para>
/// The server loop immediately creates the next <see cref="NamedPipeServerStream"/> after a
/// connection arrives so concurrent Core requests are never queued.
/// </para>
/// </summary>
internal static class HelperPipeServer
{
    internal static async Task RunAsync(CancellationToken ct)
    {
        Console.WriteLine($@"[Helper] Listening on \\.\pipe\{PebProtocol.ControlPipeName}");

        bool isFirstInstance = true;

        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe = CreatePipeInstance(isFirstInstance);
            isFirstInstance = false;

            try
            {
                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // See PipeServer.RunAsync for why UnauthorizedAccessException is included here:
                // FILE_FLAG_FIRST_PIPE_INSTANCE conflicts surface as ERROR_ACCESS_DENIED, not
                // ERROR_PIPE_BUSY.
                await pipe.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException(
                    $@"Could not create \\.\pipe\{PebProtocol.ControlPipeName} — " +
                    "it may already be owned by another process (pipe-squat attempt or a prior " +
                    "Helper instance that has not fully exited yet).",
                    ex);
            }

            // Fire-and-forget: handle concurrently; loop back immediately.
            _ = HandleConnectionAsync(pipe, ct);
        }
    }

    /// <summary>
    /// Creates one control-pipe instance with the restrictive DACL from <see cref="ControlPipeAcl"/>.
    /// Only the very first instance gets <see cref="PipeOptions.FirstPipeInstance"/> (anti-squat);
    /// later instances (for concurrent Core requests) omit it.
    /// </summary>
    private static NamedPipeServerStream CreatePipeInstance(bool isFirst)
    {
        PipeOptions options = PipeOptions.Asynchronous;
        if (isFirst) options |= PipeOptions.FirstPipeInstance;

        return NamedPipeServerStreamAcl.Create(
            PebProtocol.ControlPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: ControlPipeAcl.Create());
    }

    private static async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            try
            {
                ControlMessage? msg = await ControlChannel.ReadAsync(pipe, ct).ConfigureAwait(false);

                switch (msg)
                {
                    case LaunchApprovalUiCommand launchUi:
                    {
                        HelperResult result = await ApprovalLauncher
                            .LaunchAsync(launchUi, ct).ConfigureAwait(false);
                        await ControlChannel.WriteAsync(pipe, result, ct).ConfigureAwait(false);
                        break;
                    }

                    case ResolveClientImageCommand resolveImage:
                    {
                        HelperResult result = ClientImageResolver.Resolve(resolveImage);
                        await ControlChannel.WriteAsync(pipe, result, ct).ConfigureAwait(false);
                        break;
                    }

                    case GetInteractiveSessionInfoCommand sessionInfoCmd:
                    {
                        // Pure OS query, no policy — see SessionInspector's remarks (review #12).
                        var info = sessionInfoCmd.TargetSessionId > 0
                            ? SessionInspector.Inspect(
                                sessionInfoCmd.TargetSessionId, sessionInfoCmd.ExpectedUserSid)
                            : SessionInspector.InspectDiagnostic();
                        var result = new HelperResult
                        {
                            RequestId   = sessionInfoCmd.RequestId,
                            Success     = true,
                            SessionInfo = info
                        };
                        await ControlChannel.WriteAsync(pipe, result, ct).ConfigureAwait(false);
                        break;
                    }

                    case LaunchProcessCommand launchProc:
                    {
                        // ProcessLauncher writes HelperOutputChunk messages directly to the pipe,
                        // then we write the terminal HelperResult.
                        HelperResult result = await ProcessLauncher
                            .LaunchAsync(launchProc, pipe, ct).ConfigureAwait(false);
                        await ControlChannel.WriteAsync(pipe, result, ct).ConfigureAwait(false);
                        break;
                    }

                    case Heartbeat hb:
                    {
                        await ControlChannel.WriteAsync(pipe, new Heartbeat
                        {
                            Source    = "helper",
                            SentAtUtc = DateTimeOffset.UtcNow,
                            Sequence  = hb.Sequence + 1
                        }, ct).ConfigureAwait(false);
                        break;
                    }

                    case null:
                        Console.WriteLine("[Helper] Connection closed without a command.");
                        break;

                    default:
                        Console.Error.WriteLine(
                            $"[Helper] Unknown command type: {msg.GetType().Name} — ignored.");
                        break;
                }
            }
            catch (OperationCanceledException) { /* shutdown */ }
            catch (Exception ex)
            {
                Console.Error.WriteLine(
                    $"[Helper] Connection error: {ex.GetType().Name}: {ex.Message}");
            }
        }
    }
}
