using System.Buffers.Binary;
using System.Text.Json;

namespace Hal9000.Peb.Contracts.Wire;

/// <summary>
/// Length-prefixed (4-byte big-endian) UTF-8 JSON framing for <see cref="PebMessage"/> over any
/// duplex <see cref="Stream"/> (named pipe, etc.). Shared by Core and the client SDK so framing is
/// defined in exactly one place.
/// </summary>
public static class MessageChannel
{
    /// <summary>Hard cap on a single frame to bound memory and resist abuse.</summary>
    public const int MaxMessageBytes = 16 * 1024 * 1024;

    public static async Task WriteAsync(Stream stream, PebMessage message, CancellationToken cancellationToken)
    {
        byte[] payload = JsonSerializer.SerializeToUtf8Bytes(message, PebJson.Options);
        byte[] header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads one frame. Returns null on a clean end-of-stream at a frame boundary.</summary>
    public static async Task<PebMessage?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        byte[] header = new byte[4];
        if (!await ReadExactAsync(stream, header, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length <= 0 || length > MaxMessageBytes)
        {
            throw new InvalidDataException($"Invalid PEB frame length: {length}.");
        }

        byte[] payload = new byte[length];
        if (!await ReadExactAsync(stream, payload, cancellationToken).ConfigureAwait(false))
        {
            throw new EndOfStreamException("Truncated PEB frame body.");
        }

        return JsonSerializer.Deserialize<PebMessage>(payload, PebJson.Options);
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (offset == 0)
                {
                    return false;
                }
                throw new EndOfStreamException("Truncated PEB frame header.");
            }
            offset += read;
        }
        return true;
    }
}
