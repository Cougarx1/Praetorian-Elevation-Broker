using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Client;

/// <summary>
/// Controls whether the client requires cryptographic authentication of the production broker.
/// Development mode is explicit so an Authenticode or chain-validation failure can never
/// silently downgrade a production connection.
/// </summary>
public enum BrokerAuthenticationMode
{
    ProductionRequired,
    ExplicitDevelopment
}

/// <summary>
/// AI-agnostic client SDK for the PEB. Connects to the local named pipe, performs capability
/// negotiation (review #8), and submits preview/execution requests. One connection per instance.
/// </summary>
public sealed class PebClient : IAsyncDisposable
{
    private readonly NamedPipeClientStream _pipe;
    private readonly BrokerAuthenticationMode _brokerAuthenticationMode;

    public string ClientId { get; }
    public IReadOnlyList<string> GrantedCapabilities { get; private set; } = Array.Empty<string>();
    public int NegotiatedProtocolVersion { get; private set; }

    public PebClient(
        string clientId,
        BrokerAuthenticationMode brokerAuthenticationMode = BrokerAuthenticationMode.ProductionRequired)
    {
        ClientId = clientId;
        _brokerAuthenticationMode = brokerAuthenticationMode;
        _pipe = new NamedPipeClientStream(".", PebProtocol.ClientPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
    }

    /// <summary>Connect and negotiate capabilities. Throws if the broker denies the handshake.</summary>
    public async Task ConnectAsync(
        string clientVersion,
        IReadOnlyList<string> requestedCapabilities,
        CancellationToken cancellationToken = default)
    {
        await _pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
        BrokerIdentityVerifier.Verify(_pipe, _brokerAuthenticationMode);

        await MessageChannel.WriteAsync(_pipe, new HelloRequest
        {
            ClientId              = ClientId,
            ClientVersion         = clientVersion,
            MaxProtocolVersion    = PebProtocol.Version,
            RequestedCapabilities = requestedCapabilities
        }, cancellationToken).ConfigureAwait(false);

        var response = await MessageChannel.ReadAsync(_pipe, cancellationToken).ConfigureAwait(false);
        switch (response)
        {
            case HelloResponse ack:
                GrantedCapabilities        = ack.GrantedCapabilities;
                NegotiatedProtocolVersion  = ack.NegotiatedProtocolVersion;
                break;
            case DeniedMessage denied:
                throw new InvalidOperationException($"Handshake denied: {denied.Reason} — {denied.Detail}");
            default:
                throw new InvalidOperationException("Unexpected handshake response from broker.");
        }
    }

    /// <summary>Submit a preview request: returns what WOULD run, with no privileged action.</summary>
    public Task<PebMessage> PreviewAsync(
        RunnerKind runner,
        string executable,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        string reason,
        CancellationToken cancellationToken = default)
        => SendSingleAsync(new ExecRequest
        {
            RequestId        = Guid.NewGuid(),
            ClientId         = ClientId,
            Runner           = runner,
            Executable       = executable,
            Arguments        = arguments,
            WorkingDirectory = workingDirectory,
            Reason           = reason,
            Preview          = true
        }, cancellationToken);

    /// <summary>
    /// Submit a real execution request. Live <see cref="OutputMessage"/> chunks are delivered to
    /// <paramref name="onOutput"/> as they arrive; the terminal <see cref="ResultMessage"/> or
    /// <see cref="DeniedMessage"/> is returned when execution completes or is denied.
    /// </summary>
    public async Task<PebMessage> ExecuteAsync(
        RunnerKind runner,
        string executable,
        IReadOnlyList<string> arguments,
        string workingDirectory,
        string reason,
        Action<OutputMessage>? onOutput = null,
        Action<QueuedMessage>? onQueued = null,
        CancellationToken cancellationToken = default)
    {
        var request = new ExecRequest
        {
            RequestId        = Guid.NewGuid(),
            ClientId         = ClientId,
            Runner           = runner,
            Executable       = executable,
            Arguments        = arguments,
            WorkingDirectory = workingDirectory,
            Reason           = reason,
            Preview          = false
        };

        await MessageChannel.WriteAsync(_pipe, request, cancellationToken).ConfigureAwait(false);

        // Read OutputMessage/QueuedMessage frames until we get a terminal message.
        //
        // Real, critical bug found live on HAL9000 during Task 28 (locked-workstation queue
        // verification, 2026-07-06): this loop only special-cased OutputMessage as non-terminal —
        // QueuedMessage (the Phase 6 "your request is queued, nobody's denied it" notice) fell
        // through to `return msg`, so every real client built on this SDK would receive it as if
        // it were the FINAL answer the moment a request ever needed to queue (locked screen,
        // disconnected session, RDP, headless). Core's own queueing logic was working completely
        // correctly the whole time; this SDK method simply never gave any client a chance to keep
        // waiting for the actual terminal ResultMessage/DeniedMessage that follows. This meant the
        // entire client-facing benefit of Phase 6's headline feature was unreachable by every
        // real client — confirmed by hitting it firsthand via the reference DemoClient.
        while (true)
        {
            var msg = await MessageChannel.ReadAsync(_pipe, cancellationToken).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Broker closed the connection without a terminal message.");

            if (msg is OutputMessage output)
            {
                onOutput?.Invoke(output);
                continue;
            }

            if (msg is QueuedMessage queued)
            {
                onQueued?.Invoke(queued);
                continue;
            }

            return msg; // ResultMessage or DeniedMessage
        }
    }

    /// <summary>Send an arbitrary request and await the single broker response (no streaming).</summary>
    public async Task<PebMessage> SendSingleAsync(ExecRequest request, CancellationToken cancellationToken = default)
    {
        await MessageChannel.WriteAsync(_pipe, request, cancellationToken).ConfigureAwait(false);
        var response = await MessageChannel.ReadAsync(_pipe, cancellationToken).ConfigureAwait(false);
        return response ?? throw new InvalidOperationException("Broker closed the connection without responding.");
    }

    public async ValueTask DisposeAsync() => await _pipe.DisposeAsync().ConfigureAwait(false);
}
