namespace Hal9000.Peb.ApprovalUi;

/// <summary>
/// JSON data model written by <c>WpfApproval</c> in Core and read by this process.
/// Plain POCO — no reference to the Contracts assembly (keeps ApprovalUi dependency-free).
/// </summary>
public sealed class ApprovalRequestData
{
    public string RequestId       { get; set; } = string.Empty;
    public string ClientId        { get; set; } = string.Empty;
    public string Nonce           { get; set; } = string.Empty;
    public string Runner          { get; set; } = string.Empty;
    public string Executable      { get; set; } = string.Empty;
    public IReadOnlyList<string>  Arguments      { get; set; } = Array.Empty<string>();
    public string WorkingDirectory { get; set; } = string.Empty;
    public string TokenMode       { get; set; } = string.Empty;
    public string Reason          { get; set; } = string.Empty;
    public string CommandHash     { get; set; } = string.Empty;
    public string RequestedAt     { get; set; } = string.Empty;
}
