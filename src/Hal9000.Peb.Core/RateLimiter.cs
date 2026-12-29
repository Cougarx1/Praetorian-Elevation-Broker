using System.Collections.Concurrent;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 6 guardrail (design instruction: "do not allow an untrusted or broken client to spam
/// infinite approval requests"). Applied in <see cref="RequestPipeline"/> before ANY audit write,
/// capability check, or approval attempt — the cheapest possible rejection point, so a flooding
/// client costs the broker as little as possible per rejected request.
/// <para>
/// Three independent dimensions, matching the design brief exactly: per client ID, per
/// (best-effort) user SID, and per target executable — each with its own per-minute ceiling, plus
/// a short burst window shared across all three so a sudden spike is caught even before the
/// per-minute window would trip. A request is rejected if it exceeds ANY one of these; it is not a
/// weighted score.
/// </para>
/// </summary>
public sealed class RateLimitOptions
{
    public int PerMinutePerClient     { get; init; } = 30;
    public int PerMinutePerExecutable { get; init; } = 20;
    public int PerMinutePerSid        { get; init; } = 30;

    /// <summary>Max requests allowed within <see cref="BurstWindow"/>, across any single
    /// dimension — catches a sudden flood faster than waiting for the per-minute window to fill.</summary>
    public int BurstSize { get; init; } = 8;
    public TimeSpan BurstWindow { get; init; } = TimeSpan.FromSeconds(5);

    public static RateLimitOptions Default { get; } = new();
}

public sealed record RateLimitDecision(bool Allowed, string? Reason)
{
    public static readonly RateLimitDecision Allow = new(true, null);
}

public interface IRateLimiter
{
    /// <summary>
    /// Records this attempt and returns whether it is allowed. Recording happens regardless of
    /// the outcome — a rejected attempt still counts against the window, otherwise a client at
    /// the ceiling could keep probing for free.
    /// </summary>
    RateLimitDecision CheckAndRecord(string clientId, string? userSid, string executable, DateTimeOffset nowUtc);
}

/// <summary>
/// In-memory sliding-window limiter. Deliberately simple (a per-key timestamp queue, pruned on
/// each check) — this is a guardrail against a broken or hostile client hammering a
/// single-workstation broker, not a distributed rate-limiting service; there is exactly one Core
/// process and no need for shared/external state.
/// </summary>
public sealed class SlidingWindowRateLimiter : IRateLimiter
{
    private readonly RateLimitOptions _options;
    private readonly ConcurrentDictionary<string, ConcurrentQueue<DateTimeOffset>> _windows = new();

    public SlidingWindowRateLimiter(RateLimitOptions? options = null)
        => _options = options ?? RateLimitOptions.Default;

    public RateLimitDecision CheckAndRecord(
        string clientId, string? userSid, string executable, DateTimeOffset nowUtc)
    {
        // Burst check first — it's the tightest window and should trip before the per-minute one
        // does on a genuine flood, giving a more specific/faster-acting signal in logs.
        foreach (var (key, limit) in BurstKeys(clientId, userSid, executable))
        {
            int count = RecordAndCount(key, nowUtc, _options.BurstWindow);
            if (count > limit)
            {
                return new RateLimitDecision(false,
                    $"Burst limit exceeded for {key} ({count} requests within {_options.BurstWindow.TotalSeconds:F0}s, limit {limit}).");
            }
        }

        foreach (var (key, limit) in PerMinuteKeys(clientId, userSid, executable))
        {
            int count = RecordAndCount(key, nowUtc, TimeSpan.FromMinutes(1));
            if (count > limit)
            {
                return new RateLimitDecision(false,
                    $"Rate limit exceeded for {key} ({count} requests in the last minute, limit {limit}).");
            }
        }

        return RateLimitDecision.Allow;
    }

    private IEnumerable<(string Key, int Limit)> BurstKeys(string clientId, string? userSid, string executable)
    {
        yield return ($"burst:client:{clientId}", _options.BurstSize);
        if (userSid is not null) yield return ($"burst:sid:{userSid}", _options.BurstSize);
        yield return ($"burst:exe:{executable}", _options.BurstSize);
    }

    private IEnumerable<(string Key, int Limit)> PerMinuteKeys(string clientId, string? userSid, string executable)
    {
        yield return ($"min:client:{clientId}", _options.PerMinutePerClient);
        if (userSid is not null) yield return ($"min:sid:{userSid}", _options.PerMinutePerSid);
        yield return ($"min:exe:{executable}", _options.PerMinutePerExecutable);
    }

    /// <summary>Appends <paramref name="nowUtc"/> to the named window's queue, prunes entries
    /// older than <paramref name="window"/>, and returns the resulting count.</summary>
    private int RecordAndCount(string key, DateTimeOffset nowUtc, TimeSpan window)
    {
        var queue = _windows.GetOrAdd(key, static _ => new ConcurrentQueue<DateTimeOffset>());
        queue.Enqueue(nowUtc);

        DateTimeOffset cutoff = nowUtc - window;
        while (queue.TryPeek(out DateTimeOffset oldest) && oldest < cutoff)
        {
            queue.TryDequeue(out _);
        }

        return queue.Count;
    }
}
