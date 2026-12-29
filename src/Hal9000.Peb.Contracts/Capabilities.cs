namespace Hal9000.Peb.Contracts;

/// <summary>
/// Named capabilities exchanged during the Hello handshake (review #8 — capability negotiation).
/// Clients advertise what they understand; the broker grants the intersection it supports.
/// </summary>
public static class PebCapabilities
{
    public const string Preview = "preview";
    public const string Streaming = "streaming";
    public const string PowerShell = "powershell";
    public const string Cmd = "cmd";
    public const string Native = "native";
}
