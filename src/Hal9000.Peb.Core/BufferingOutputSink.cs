using System.Text;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Wraps an inner <see cref="IOutputSink"/>, forwarding every chunk to it while also accumulating
/// a UTF-8 text copy for the forensic audit transcript.
/// <para>
/// Buffering is capped at <see cref="MaxAuditBytes"/> to prevent memory exhaustion on large
/// or runaway outputs. Overflow is flagged via <see cref="AuditBufferTruncated"/>; the full
/// stream still reaches the inner sink (and therefore the client).
/// </para>
/// </summary>
internal sealed class BufferingOutputSink : IOutputSink
{
    private const long MaxAuditBytes = 1 * 1024 * 1024; // 1 MB capture limit

    private readonly IOutputSink _inner;
    private readonly StringBuilder _stdout = new();
    private readonly StringBuilder _stderr = new();
    private long _totalBuffered;

    public bool AuditBufferTruncated { get; private set; }
    public string StdoutText => _stdout.ToString();
    public string StderrText => _stderr.ToString();

    public BufferingOutputSink(IOutputSink inner) => _inner = inner;

    public async ValueTask EmitAsync(OutputStream stream, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        await _inner.EmitAsync(stream, data, cancellationToken).ConfigureAwait(false);

        long newTotal = Interlocked.Add(ref _totalBuffered, (long)data.Length);
        if (newTotal <= MaxAuditBytes)
        {
            string text = Encoding.UTF8.GetString(data.Span);
            if (stream == OutputStream.Stdout) _stdout.Append(text);
            else _stderr.Append(text);
        }
        else
        {
            AuditBufferTruncated = true;
        }
    }
}
