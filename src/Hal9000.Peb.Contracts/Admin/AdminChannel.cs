using System.Buffers.Binary;
using System.Text.Json;

namespace Hal9000.Peb.Contracts.Admin;

/// <summary>
/// Length-prefixed JSON framing for the admin/diagnostics pipe. Structurally identical to
/// <see cref="ControlChannel"/> and <see cref="Wire.MessageChannel"/> (same 4-byte big-endian
/// length prefix, same <see cref="PebJson.Options"/>) but typed to <see cref="AdminMessage"/> —
/// kept as its own small class rather than a generic helper so each protocol's message universe
/// stays a compile-time-checked, closed set (design principle carried over from Phase 1-5).
/// </summary>
public static class AdminChannel
{
    // Status messages are tiny; this ceiling only guards against a malformed/hostile frame.
    private const int MaxMessageBytes = 1 * 1024 * 1024;

    public static async Task<AdminMessage?> ReadAsync(
        Stream stream, CancellationToken cancellationToken)
    {
        byte[] lenBuf = new byte[4];
        int read = 0;
        while (read < 4)
        {
            int n = await stream.ReadAsync(lenBuf.AsMemory(read, 4 - read), cancellationToken)
                .ConfigureAwait(false);
            if (n == 0) return null;
            read += n;
        }

        int length = BinaryPrimitives.ReadInt32BigEndian(lenBuf);
        if (length <= 0 || length > MaxMessageBytes)
            throw new InvalidDataException($"AdminChannel: invalid message length {length}.");

        byte[] body = new byte[length];
        int bodyRead = 0;
        while (bodyRead < length)
        {
            int n = await stream.ReadAsync(body.AsMemory(bodyRead, length - bodyRead), cancellationToken)
                .ConfigureAwait(false);
            if (n == 0)
                throw new EndOfStreamException(
                    $"AdminChannel: stream closed mid-message (got {bodyRead}/{length} bytes).");
            bodyRead += n;
        }

        return JsonSerializer.Deserialize<AdminMessage>(body, PebJson.Options);
    }

    public static async Task WriteAsync(
        Stream stream, AdminMessage message, CancellationToken cancellationToken)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes<AdminMessage>(message, PebJson.Options);

        byte[] lenBuf = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, body.Length);

        await stream.WriteAsync(lenBuf.AsMemory(), cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(body.AsMemory(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
