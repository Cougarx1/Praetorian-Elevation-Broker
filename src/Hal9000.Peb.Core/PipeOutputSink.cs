using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Wire;

namespace Hal9000.Peb.Core;

/// <summary>
/// <see cref="IOutputSink"/> implementation that serializes live process output as
/// <see cref="OutputMessage"/> frames on the client pipe.
/// <para>
/// stdout and stderr are pumped concurrently by the executor, so writes are serialized through
/// a <see cref="SemaphoreSlim"/> — named pipes do not support concurrent writes safely.
/// </para>
/// </summary>
internal sealed class PipeOutputSink : IOutputSink, IAsyncDisposable
{
    private readonly PipeStream _pipe;
    private readonly Guid _requestId;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private long _seq;

    public PipeOutputSink(PipeStream pipe, Guid requestId)
    {
        _pipe = pipe;
        _requestId = requestId;
    }

    public async ValueTask EmitAsync(OutputStream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        long seq = Interlocked.Increment(ref _seq);
        var message = new OutputMessage
        {
            RequestId = _requestId,
            Stream    = stream,
            Seq       = seq,
            Data      = Convert.ToBase64String(data.Span)
        };

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await MessageChannel.WriteAsync(_pipe, message, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public ValueTask DisposeAsync()
    {
        _writeLock.Dispose();
        return ValueTask.CompletedTask;
    }
}
