using System.Security.Cryptography;
using System.Text;

namespace Hal9000.Peb.Contracts;

/// <summary>
/// Immutable description of exactly what would be executed. Once built by the Core
/// pipeline it is never mutated; the approval dialog shows it verbatim and Dispatch
/// executes precisely it. The canonical form is the basis for the command fingerprint
/// (review #3) and the signed <see cref="ApprovedRequest"/> (review #1).
/// </summary>
public sealed record CommandDescriptor
{
    public required RunnerKind Runner { get; init; }
    public required string Executable { get; init; }
    public required IReadOnlyList<string> Arguments { get; init; }
    public required string WorkingDirectory { get; init; }
    public required TokenMode TokenMode { get; init; }

    /// <summary>Mandatory human-readable justification (review #4). Empty is invalid.</summary>
    public required string Reason { get; init; }

    /// <summary>
    /// Deterministic, stable canonical serialization used for hashing and signing.
    /// Field order and formatting are fixed; do not change without bumping the protocol.
    /// </summary>
    public string ToCanonicalString()
    {
        var sb = new StringBuilder();
        sb.Append("v=").Append(PebProtocol.Version).Append('\n');
        sb.Append("runner=").Append(Runner).Append('\n');
        sb.Append("exe=").Append(Executable).Append('\n');
        sb.Append("cwd=").Append(WorkingDirectory).Append('\n');
        sb.Append("token=").Append(TokenMode).Append('\n');
        sb.Append("reason=").Append(Reason).Append('\n');
        for (int i = 0; i < Arguments.Count; i++)
        {
            sb.Append("arg[").Append(i).Append("]=").Append(Arguments[i]).Append('\n');
        }
        return sb.ToString();
    }

    /// <summary>SHA-256 over the canonical form, formatted as "sha256:&lt;lowerhex&gt;".</summary>
    public string ComputeSha256()
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(ToCanonicalString()));
        return "sha256:" + Convert.ToHexStringLower(hash);
    }

    /// <summary>True when the descriptor is structurally valid (used at the Authenticate stage).</summary>
    public bool IsValid(out string? error)
    {
        if (string.IsNullOrWhiteSpace(Executable)) { error = "Executable is required."; return false; }
        if (string.IsNullOrWhiteSpace(WorkingDirectory)) { error = "WorkingDirectory is required."; return false; }
        if (string.IsNullOrWhiteSpace(Reason)) { error = "Reason (justification) is mandatory."; return false; }
        if (Arguments is null) { error = "Arguments must not be null."; return false; }
        error = null;
        return true;
    }
}
