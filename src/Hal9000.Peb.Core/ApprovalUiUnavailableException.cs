namespace Hal9000.Peb.Core;

/// <summary>No authenticated human decision was obtained; never report this as owner denial.</summary>
internal sealed class ApprovalUiUnavailableException(string message) : Exception(message);
