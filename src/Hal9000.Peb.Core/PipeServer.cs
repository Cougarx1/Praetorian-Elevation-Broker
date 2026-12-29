using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Accepts client connections on the PEB named pipe and hands each to a <see cref="ConnectionHandler"/>.
/// </summary>
/// <remarks>
/// Phase 4 hardening (design §7.2): the pipe is created with a restrictive DACL (interactive
/// user SID + the identity Core runs under only — no <c>Everyone</c>/<c>ANONYMOUS</c>/network,
/// see <see cref="PipeAcl"/>) and the very first instance is created with
/// <see cref="PipeOptions.FirstPipeInstance"/> so a rogue process cannot squat the pipe name
/// before Core starts. Subsequent instances (needed for concurrent connections) omit that flag —
/// by then the name is legitimately owned by this process.
/// </remarks>
public sealed class PipeServer
{
    private readonly ClientRegistry _registry;
    private readonly IAuditSink _audit;
    private readonly IApprovalGateway _approval;
    private readonly Dispatch _dispatch;
    private readonly IClientImageResolver _imageResolver;
    private readonly IApprovalQueueGate _queueGate;
    private readonly IRateLimiter? _rateLimiter;
    private readonly ISessionInfoProvider? _sessionInfoProvider;

    /// <summary>
    /// Phase 6: <paramref name="queueGate"/> and <paramref name="rateLimiter"/> are shared across
    /// every connection this server accepts — there is one screen and one Helper for the whole
    /// workstation, so queueing/session-availability state and rate-limit windows must be
    /// process-wide singletons, not per-connection. Defaulted so the pre-Phase-6 constructor shape
    /// (and every existing test that builds a <see cref="PipeServer"/>) keeps compiling.
    /// </summary>
    public PipeServer(
        ClientRegistry        registry,
        IAuditSink             audit,
        IApprovalGateway       approval,
        Dispatch               dispatch,
        IClientImageResolver   imageResolver,
        IApprovalQueueGate?    queueGate = null,
        IRateLimiter?          rateLimiter = null,
        ISessionInfoProvider?  sessionInfoProvider = null)
    {
        _registry      = registry;
        _audit         = audit;
        _approval      = approval;
        _dispatch      = dispatch;
        _imageResolver = imageResolver;
        _queueGate     = queueGate ?? new AlwaysReadyQueueGate();
        _rateLimiter   = rateLimiter;
        _sessionInfoProvider = sessionInfoProvider;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        Console.WriteLine($@"Listening on \\.\pipe\{PebProtocol.ClientPipeName}  (Ctrl+C to stop)");

        bool isFirstInstance = true;

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream pipe = CreatePipeInstance(isFirstInstance);
            isFirstInstance = false;

            try
            {
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Anti-squat failure on the first instance: FILE_FLAG_FIRST_PIPE_INSTANCE makes
                // Win32 fail with ERROR_ACCESS_DENIED (surfaced by .NET as
                // UnauthorizedAccessException, not IOException) when the name is already owned —
                // by another process, or a previous instance of Core that has not yet released it.
                // Fail loud rather than silently degrading (design §4 — fail safe).
                await pipe.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException(
                    $@"Could not create \\.\pipe\{PebProtocol.ClientPipeName} — " +
                    "it may already be owned by another process (pipe-squat attempt or a prior " +
                    "Core instance that has not fully exited yet).",
                    ex);
            }

            _ = HandleConnectionAsync(pipe, cancellationToken);
        }
    }

    /// <summary>
    /// Creates one pipe instance with the restrictive DACL from <see cref="PipeAcl"/>.
    /// Only <paramref name="isFirst"/> gets <see cref="PipeOptions.FirstPipeInstance"/>, which
    /// enforces the anti-squat guarantee at the point the name is first claimed.
    /// </summary>
    private static NamedPipeServerStream CreatePipeInstance(bool isFirst)
    {
        PipeOptions options = PipeOptions.Asynchronous;
        if (isFirst) options |= PipeOptions.FirstPipeInstance;

        return NamedPipeServerStreamAcl.Create(
            PebProtocol.ClientPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: PipeAcl.CreateClientPipeSecurity());
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe)
        {
            var handler = new ConnectionHandler(
                _registry, _audit, _approval, _dispatch, _imageResolver, _queueGate, _rateLimiter,
                _sessionInfoProvider);
            try
            {
                await handler.RunAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                await Console.Error.WriteLineAsync($"[connection] {ex.GetType().Name}: {ex.Message}")
                    .ConfigureAwait(false);
            }
        }
    }
}
