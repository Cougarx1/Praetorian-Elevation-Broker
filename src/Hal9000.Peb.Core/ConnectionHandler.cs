using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Audit;
using Hal9000.Peb.Contracts.Wire;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Handles a single client connection: capability negotiation (review #8) followed by a request
/// loop. Each <see cref="ExecRequest"/> is fed through the <see cref="RequestPipeline"/> with a
/// per-request <see cref="PipeOutputSink"/> so live output frames arrive before the terminal
/// result message.
/// <para>
/// Phase 6: the queue gate and rate limiter are process-wide singletons (one screen, one Helper,
/// one set of rate-limit windows regardless of how many clients are connected) supplied by
/// <see cref="CoreHostedService"/>/<see cref="PipeServer"/> and passed straight through to each
/// per-connection <see cref="RequestPipeline"/>. <c>identity.SessionId</c>/<c>identity.UserSid</c>
/// (resolved during Phase 4 identity verification, below) give every audit entry for this
/// connection its correlation fields for free.
/// </para>
/// </summary>
public sealed class ConnectionHandler
{
    private static readonly string[] SupportedCapabilities =
    {
        PebCapabilities.Preview,
        PebCapabilities.Streaming,
        PebCapabilities.PowerShell,
        PebCapabilities.Cmd,
        PebCapabilities.Native
    };

    private readonly ClientRegistry _registry;
    private readonly IAuditSink _audit;
    private readonly IApprovalGateway _approval;
    private readonly Dispatch _dispatch;
    private readonly IClientImageResolver _imageResolver;
    private readonly IApprovalQueueGate _queueGate;
    private readonly IRateLimiter? _rateLimiter;
    private readonly ISessionInfoProvider? _sessionInfoProvider;

    public ConnectionHandler(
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

    public async Task RunAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        // ── Capability negotiation. ────────────────────────────────────────────────
        var first = await MessageChannel.ReadAsync(pipe, cancellationToken).ConfigureAwait(false);
        if (first is not HelloRequest hello)
        {
            await Deny(pipe, Guid.Empty, DenialReason.NotNegotiated,
                "Expected a Hello message to open the connection.", cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        var client = _registry.Find(hello.ClientId);
        if (client is null || !client.Enabled)
        {
            await Deny(pipe, Guid.Empty, DenialReason.AuthFailed,
                $"Client '{hello.ClientId}' is not registered or is disabled.", cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        // Phase 4 (design §7.10): the self-reported clientId is not enough — verify the actual
        // connecting process image + Authenticode signature + session against the registry entry.
        ClientIdentityVerifier.Result identity = await ClientIdentityVerifier
            .VerifyAsync(pipe, client, _imageResolver, cancellationToken, _sessionInfoProvider)
            .ConfigureAwait(false);
        if (!identity.Ok)
        {
            Console.Error.WriteLine(
                $"[auth] DENY client='{client.ClientId}' pid={identity.Pid}: {identity.Detail}");
            await Deny(pipe, Guid.Empty, DenialReason.AuthFailed,
                identity.Detail ?? "Client identity verification failed.", cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        Console.WriteLine(
            $"[auth] OK client='{client.ClientId}' pid={identity.Pid} path='{identity.ImagePath}' " +
            $"thumbprint='{identity.Thumbprint ?? "(dev)"}'");

        string[] granted = SupportedCapabilities
            .Intersect(hello.RequestedCapabilities, StringComparer.OrdinalIgnoreCase)
            .Intersect(client.Capabilities, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        int negotiatedVersion = Math.Min(hello.MaxProtocolVersion, PebProtocol.Version);

        await MessageChannel.WriteAsync(pipe, new HelloResponse
        {
            NegotiatedProtocolVersion = negotiatedVersion,
            GrantedCapabilities       = granted,
            SessionToken              = Guid.NewGuid().ToString("N")
        }, cancellationToken).ConfigureAwait(false);

        Console.WriteLine($"[hello] client='{client.ClientId}' v{negotiatedVersion} caps=[{string.Join(",", granted)}]");

        var pipeline = new RequestPipeline(
            _audit, granted, _approval, _dispatch, _queueGate, _rateLimiter,
            identity.SessionId, identity.UserSid);

        // ── Request loop. ─────────────────────────────────────────────────────────
        while (!cancellationToken.IsCancellationRequested)
        {
            PebMessage? message;
            try
            {
                message = await MessageChannel.ReadAsync(pipe, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                break; // Client closed or sent a malformed frame.
            }

            if (message is null)
            {
                break;
            }

            if (message is ExecRequest request)
            {
                // Create a per-request sink so output frames are written before the terminal message.
                await using var sink = new PipeOutputSink(pipe, request.RequestId);

                // Phase 6: if the pipeline has to queue waiting for a displayable session, this
                // fires once so the client doesn't mistake a long, legitimate wait for a hang.
                bool queuedNoticeSent = false;
                Task OnIntermediate(PebMessage intermediate, CancellationToken ct)
                {
                    if (queuedNoticeSent) return Task.CompletedTask;
                    queuedNoticeSent = true;
                    return MessageChannel.WriteAsync(pipe, intermediate, ct);
                }

                var response = await pipeline
                    .ProcessAsync(request, client, sink, cancellationToken, OnIntermediate)
                    .ConfigureAwait(false);
                await MessageChannel.WriteAsync(pipe, response, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await Deny(pipe, Guid.Empty, DenialReason.Error,
                    $"Unexpected message type after handshake: {message.GetType().Name}.",
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static Task Deny(NamedPipeServerStream pipe, Guid requestId, DenialReason reason,
        string detail, CancellationToken cancellationToken)
        => MessageChannel.WriteAsync(pipe,
            new DeniedMessage { RequestId = requestId, Reason = reason, Detail = detail },
            cancellationToken);
}
