using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Principal;
using Hal9000.Peb.Contracts.Session;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Core;
using Xunit;

namespace Hal9000.Peb.Tests;

/// <summary>
/// Design §14 target: "ClientIdentityVerifier logic" (design §7.10, review #9 hardening).
/// Exercises the real verifier against a genuinely connected named pipe (both ends owned by
/// this test process) rather than mocking <see cref="NamedPipeServerStream"/>, since the class
/// under test P/Invokes directly against the pipe handle
/// (<c>GetNamedPipeClientProcessId</c>/<c>GetNamedPipeClientSessionId</c>).
/// <para>
/// A subset of scenarios can only pass when this process is running in the machine's active
/// console session (the same fix applied in Phase 4 after a real production bug — see
/// <see cref="ClientIdentityVerifier"/> remarks on <c>WTSGetActiveConsoleSessionId</c>). Those are
/// marked <see cref="SkippableFactAttribute"/> and skip cleanly under a headless/remote test
/// runner instead of producing a false failure unrelated to the logic being tested.
/// </para>
/// </summary>
public sealed class ClientIdentityVerifierTests
{
    /// <summary>True when this process's session is the session VerifyAsync will treat as
    /// authoritative — i.e. tests gated on this will actually exercise the post-session-check
    /// code path instead of always failing at the session check for environmental reasons.</summary>
    private static bool RunningInActiveConsoleSession
    {
        get
        {
            uint activeConsole = NativeMethods.WTSGetActiveConsoleSessionId();
            return activeConsole == 0xFFFFFFFF || activeConsole == (uint)Process.GetCurrentProcess().SessionId;
        }
    }

    private static async Task<(NamedPipeServerStream Server, NamedPipeClientStream Client)> ConnectedPipePairAsync()
    {
        string name = "peb-test-" + Guid.NewGuid().ToString("N");
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);

        Task serverWait = server.WaitForConnectionAsync();
        await client.ConnectAsync(2000).ConfigureAwait(false);
        await serverWait.ConfigureAwait(false);

        return (server, client);
    }

    private sealed class FakeImageResolver : IClientImageResolver
    {
        private readonly string? _path;
        public FakeImageResolver(string? path) => _path = path;
        public Task<string?> ResolveImagePathAsync(uint processId, CancellationToken cancellationToken)
            => Task.FromResult(_path);
    }

    private sealed class BoundSessionProvider : ISessionInfoProvider
    {
        public (int Session, string Sid)? Observed;
        public Task<InteractiveSessionInfo> GetSessionInfoAsync(int targetSessionId, string expectedUserSid,
            CancellationToken cancellationToken)
        {
            Observed = (targetSessionId, expectedUserSid);
            return Task.FromResult(new InteractiveSessionInfo {
                SessionId = targetSessionId, IsActive = true, IsLoggedIn = true,
                Availability = InteractiveSessionAvailability.ActiveUnlocked });
        }
        public Task<InteractiveSessionInfo> GetDiagnosticSessionInfoAsync(CancellationToken cancellationToken)
            => throw new InvalidOperationException("Ambient session must not be used");
    }

    [Fact]
    public async Task VerifyAsync_PassesKernelPipeSessionAndSidToSessionProvider()
    {
        var (server, client) = await ConnectedPipePairAsync();
        using (server)
        using (client)
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
        {
            // Production reads Hello before authentication. A read establishes the named-pipe
            // impersonation context; an unused connected pipe does not yet have one.
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            Task write = client.WriteAsync(new byte[] { 1 }, timeout.Token).AsTask();
            byte[] buffer = new byte[1];
            Assert.Equal(1, await server.ReadAsync(buffer, timeout.Token));
            await write;
            var provider = new BoundSessionProvider();
            var result = await ClientIdentityVerifier.VerifyAsync(server,
                TestFakes.DemoClient(executablePath: "*", thumbprint: "DEV"),
                new FakeImageResolver(Assembly.GetExecutingAssembly().Location),
                CancellationToken.None, provider);
            Assert.True(result.Ok, result.Detail);
            Assert.Equal((Process.GetCurrentProcess().SessionId, identity.User!.Value), provider.Observed);
        }
    }

    [Fact]
    public async Task VerifyAsync_WhenImageResolverCannotResolveTheProcess_FailsBeforeAnyOtherCheck()
    {
        // This branch fires before the session check, so it's environment-independent —
        // exercises the "process vanished between connect and verify" race.
        var (server, client) = await ConnectedPipePairAsync();
        using (server)
        using (client)
        {
            var result = await ClientIdentityVerifier.VerifyAsync(
                server, TestFakes.DemoClient(), new FakeImageResolver(null), CancellationToken.None);

            Assert.False(result.Ok);
            Assert.Contains("Could not resolve the client process image", result.Detail!);
        }
    }

    [SkippableFact]
    public async Task VerifyAsync_WithBothDevBypasses_AndAResolvableImage_Succeeds()
    {
        Skip.IfNot(RunningInActiveConsoleSession,
            "Requires the test process to be running in the machine's active console session.");

        var (server, client) = await ConnectedPipePairAsync();
        using (server)
        using (client)
        {
            var registration = TestFakes.DemoClient(executablePath: "*", thumbprint: "DEV");
            var result = await ClientIdentityVerifier.VerifyAsync(
                server, registration, new FakeImageResolver(Assembly.GetExecutingAssembly().Location),
                CancellationToken.None);

            Assert.True(result.Ok, result.Detail);
            Assert.Equal((int?)Environment.ProcessId, result.Pid);
        }
    }

    [SkippableFact]
    public async Task VerifyAsync_WithPathEnforced_AndAMismatchedResolvedPath_FailsOnPath()
    {
        Skip.IfNot(RunningInActiveConsoleSession,
            "Requires the test process to be running in the machine's active console session.");

        var (server, client) = await ConnectedPipePairAsync();
        using (server)
        using (client)
        {
            // Thumbprint bypassed (DEV) so this test isolates the path check specifically.
            var registration = TestFakes.DemoClient(executablePath: @"C:\Expected\App.exe", thumbprint: "DEV");
            var result = await ClientIdentityVerifier.VerifyAsync(
                server, registration, new FakeImageResolver(@"C:\Windows\System32\cmd.exe"), CancellationToken.None);

            Assert.False(result.Ok);
            Assert.Contains("does not match the registered path", result.Detail!);
        }
    }

    [SkippableFact]
    public async Task VerifyAsync_WithPathBypassed_ButThumbprintEnforced_AndAnUnsignedImage_FailsOnSignature()
    {
        Skip.IfNot(RunningInActiveConsoleSession,
            "Requires the test process to be running in the machine's active console session.");

        var (server, client) = await ConnectedPipePairAsync();
        using (server)
        using (client)
        {
            // This test project's own DLL is not Authenticode-signed (Phase 5 signs the shipped
            // product binaries — src\*\bin — not test assemblies), so it's a reliable "unsigned"
            // fixture without depending on any file outside the build output.
            string unsignedImage = Assembly.GetExecutingAssembly().Location;
            var registration = TestFakes.DemoClient(executablePath: "*", thumbprint: "0123456789ABCDEF0123456789ABCDEF01234567");

            var result = await ClientIdentityVerifier.VerifyAsync(
                server, registration, new FakeImageResolver(unsignedImage), CancellationToken.None);

            Assert.False(result.Ok);
            Assert.Contains("Authenticode", result.Detail!, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void DevPathWildcard_And_DevThumbprintSentinel_AreTheDocumentedEscapeHatchValues()
    {
        // Pin the exact sentinel strings: production registrations must NEVER accidentally equal
        // these (review #11 — unsigned/unchecked binaries are unsupported outside development).
        Assert.Equal("*", ClientIdentityVerifier.DevPathWildcard);
        Assert.Equal("DEV", ClientIdentityVerifier.DevThumbprintSentinel);
    }
}
