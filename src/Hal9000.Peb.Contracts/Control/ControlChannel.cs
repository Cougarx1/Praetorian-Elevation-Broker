using System.Buffers.Binary;
using System.Text.Json;
using Hal9000.Peb.Contracts.Control;

namespace Hal9000.Peb.Contracts;

/// <summary>
/// Length-prefixed JSON framing for the Core ↔ Helper control pipe.
/// Parallel to <see cref="Wire.MessageChannel"/> (which is typed to <see cref="Wire.PebMessage"/>)
/// but typed to <see cref="ControlMessage"/>. Uses the same 4-byte big-endian length prefix and
/// <see cref="PebJson.Options"/> so both sides share identical serialisation semantics.
/// </summary>
public static class ControlChannel
{
    // 8 MB ceiling — generous for control messages; normal chunks are a few KB.
    private const int MaxMessageBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Read one <see cref="ControlMessage"/> from <paramref name="stream"/>.
    /// Returns <see langword="null"/> if the stream is closed cleanly before any data arrives.
    /// </summary>
    public static async Task<ControlMessage?> ReadAsync(
        Stream            stream,
        CancellationToken cancellationToken)
    {
        // ── 4-byte big-endian length prefix ────────────────────────────────────
        byte[] lenBuf = new byte[4];
        int read = 0;
        while (read < 4)
        {
            int n = await stream.ReadAsync(lenBuf.AsMemory(read, 4 - read), cancellationToken)
                .ConfigureAwait(false);
            if (n == 0) return null;   // clean EOF before header — other side disconnected
            read += n;
        }

        int length = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
        if (length <= 0 || length > MaxMessageBytes)
            throw new InvalidDataException(
                $"ControlChannel: invalid message length {length}.");

        // ── Body ───────────────────────────────────────────────────────────────
        byte[] body = new byte[length];
        int bodyRead = 0;
        while (bodyRead < length)
        {
            int n = await stream.ReadAsync(body.AsMemory(bodyRead, length - bodyRead), cancellationToken)
                .ConfigureAwait(false);
            if (n == 0)
                throw new EndOfStreamException(
                    $"ControlChannel: stream closed mid-message (got {bodyRead}/{length} bytes).");
            bodyRead += n;
        }

        return JsonSerializer.Deserialize<ControlMessage>(body, PebJson.Options);
    }

    /// <summary>Write one <see cref="ControlMessage"/> to <paramref name="stream"/> and flush.</summary>
    public static async Task WriteAsync(
        Stream            stream,
        ControlMessage    message,
        CancellationToken cancellationToken)
    {
        // Serialise using the base type so the polymorphic discriminator is written.
        byte[] body = JsonSerializer.SerializeToUtf8Bytes<ControlMessage>(message, PebJson.Options);

        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, body.Length);

        await stream.WriteAsync(lenBuf.AsMemory(), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body.AsMemory(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
