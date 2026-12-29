using Hal9000.Peb.Contracts.Audit;

namespace Hal9000.Peb.Core;

/// <summary>
/// No-op <see cref="ISecretRedactor"/> implementation. Returns all input unchanged.
/// Used in development mode when <c>EnableSecretRedaction</c> is <see langword="false"/>
/// in <see cref="PebConfig"/>.
/// </summary>
public sealed class PassthroughSecretRedactor : ISecretRedactor
{
    /// <summary>Shared singleton; this type carries no state.</summary>
    public static readonly PassthroughSecretRedactor Instance = new();

    private PassthroughSecretRedactor() { }

    /// <inheritdoc/>
    public IReadOnlyList<string> RedactArguments(IReadOnlyList<string> arguments) => arguments;

    /// <inheritdoc/>
    public string RedactText(string text) => text;
}
