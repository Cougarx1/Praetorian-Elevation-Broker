using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Hal9000.Peb.Contracts.Audit;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 3 default <see cref="ISecretRedactor"/> implementation (review #9).
/// <para>
/// Handles two common secret shapes:
/// <list type="bullet">
///   <item>Flag–value pairs in argument lists (e.g., <c>["--password", "hunter2"]</c>
///         → <c>["--password", "****:a1b2c3d4"]</c>).</item>
///   <item>Inline <c>key=value</c> and <c>key:value</c> strings in text output
///         (e.g., Bearer tokens, connection strings, API keys).</item>
/// </list>
/// Redacted values preserve an 8-hex-char SHA-256 prefix of the original so forensic
/// correlation is possible without exposing the secret in plaintext.
/// </para>
/// <para>
/// Phase 5 adds YAML/JSON-aware redaction and customer-supplied pattern extensions.
/// </para>
/// </summary>
public sealed class PatternSecretRedactor : ISecretRedactor
{
    // ── Flags whose next positional argument is a secret value ────────────────
    private static readonly HashSet<string> SecretFlags = new(StringComparer.OrdinalIgnoreCase)
    {
        "--password",    "-p",             "/password",
        "--secret",      "--client-secret", "--client_secret",
        "--token",       "--access-token",  "--access_token",
        "--apikey",      "--api-key",       "--api_key",
        "--private-key", "--private_key",
        "--pat",
        "--bearer",
        "--connection-string", "--connectionstring",
        "--sas-token",
    };

    // ── key=value or key:value in text (word-boundary anchored) ──────────────
    // Matches: password=<value>  secret:<value>  Bearer <token>  etc.
    private static readonly Regex InlineKeyValue = new(
        @"\b(password|secret|token|apikey|api[_\-]key|pat|access[_\-]token|private[_\-]key|" +
        @"connectionstring|connection[_\-]string|sas[_\-]token)([:=])([^\s""';&|,\r\n]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    // Bearer <token>
    private static readonly Regex BearerToken = new(
        @"(?i)(bearer\s+)([A-Za-z0-9\-._~+/]{20,}={0,3})",
        RegexOptions.Compiled);

    // ── IAuditSink: RedactArguments ──────────────────────────────────────────

    /// <inheritdoc/>
    public IReadOnlyList<string> RedactArguments(IReadOnlyList<string> arguments)
    {
        if (arguments.Count == 0)
            return arguments;

        var result = new string[arguments.Count];

        // Pass 1: inline key=value within each individual arg.
        for (int i = 0; i < arguments.Count; i++)
            result[i] = RedactText(arguments[i]);

        // Pass 2: flag-then-value pairs (["--password", "hunter2"]).
        // Walk the ORIGINAL list so the flag detection is not affected by pass-1 mutations.
        for (int i = 0; i < arguments.Count - 1; i++)
        {
            if (SecretFlags.Contains(arguments[i]))
            {
                result[i + 1] = Redact(arguments[i + 1]); // replace pass-1 result with explicit redaction
                i++;                                        // skip the now-redacted value position
            }
        }

        return result;
    }

    // ── IAuditSink: RedactText ────────────────────────────────────────────────

    /// <inheritdoc/>
    public string RedactText(string text)
    {
        if (string.IsNullOrEmpty(text))
            return text;

        text = InlineKeyValue.Replace(text,
            m => m.Groups[1].Value + m.Groups[2].Value + Redact(m.Groups[3].Value));

        text = BearerToken.Replace(text,
            m => m.Groups[1].Value + Redact(m.Groups[2].Value));

        return text;
    }

    // ── Shared: replace a secret with "****:<8-hex-sha256>" ──────────────────

    private static string Redact(string value)
    {
        if (string.IsNullOrEmpty(value))
            return value;

        // First 8 hex chars of SHA-256 (32 bits) — enough for forensic correlation,
        // not enough to reconstruct the secret.
        string shortHash = Convert.ToHexStringLower(
            SHA256.HashData(Encoding.UTF8.GetBytes(value)))[..8];

        return $"****:{shortHash}";
    }
}
