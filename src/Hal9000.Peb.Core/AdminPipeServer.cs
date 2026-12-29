using System.IO.Pipes;
using Hal9000.Peb.Contracts;
using Hal9000.Peb.Contracts.Admin;
using Hal9000.Peb.Contracts.Session;

namespace Hal9000.Peb.Core;

/// <summary>
/// Phase 6: serves live, in-process diagnostic state (approval queue depth, current session
/// availability, uptime) over the admin-only pipe (<see cref="AdminPipeAcl"/>) so
/// <c>hal9000-peb status</c>/<c>--status</c> can report on a RUNNING Core instance without the two
/// processes sharing memory. Carries only <see cref="StatusRequest"/>/<see cref="StatusResponse"/>
/// — no execution capability, ever (see <see cref="AdminMessage"/> remarks).
/// </summary>
public sealed class AdminPipeServer
{
    private readonly ISessionInfoProvider _sessionInfoProvider;
    private readonly IApprovalQueueGate _queueGate;
    private readonly bool _rateLimitEnabled;
    private readonly bool _helperAvailable;
    private readonly DateTimeOffset _startedAtUtc;

    public AdminPipeServer(
        ISessionInfoProvider sessionInfoProvider,
        IApprovalQueueGate queueGate,
        bool rateLimitEnabled,
        bool helperAvailable,
        DateTimeOffset startedAtUtc)
    {
        _sessionInfoProvider = sessionInfoProvider;
        _queueGate           = queueGate;
        _rateLimitEnabled    = rateLimitEnabled;
        _helperAvailable     = helperAvailable;
        _startedAtUtc        = startedAtUtc;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        bool isFirstInstance = true;

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream pipe = CreatePipeInstance(isFirstInstance);
            isFirstInstance = false;

            try
            {
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException(
                    $@"Could not create \\.\pipe\{PebProtocol.AdminPipeName} — " +
                    "it may already be owned by another process.", ex);
            }

            _ = HandleConnectionAsync(pipe, cancellationToken);
        }
    }

    private static NamedPipeServerStream CreatePipeInstance(bool isFirst)
    {
        PipeOptions options = PipeOptions.Asynchronous;
        if (isFirst) options |= PipeOptions.FirstPipeInstance;

        return NamedPipeServerStreamAcl.Create(
            PebProtocol.AdminPipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 0,
            outBufferSize: 0,
            pipeSecurity: AdminPipeAcl.CreateAdminPipeSecurity());
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe)
        {
            try
            {
                AdminMessage? message = await AdminChannel.ReadAsync(pipe, cancellationToken)
                    .ConfigureAwait(false);

                if (message is StatusRequest request)
                {
                    InteractiveSessionInfo sessionInfo = await _sessionInfoProvider
                        .GetDiagnosticSessionInfoAsync(cancellationToken).ConfigureAwait(false);

                    var response = new StatusResponse
                    {
                        RequestId               = request.RequestId,
                        ProcessId               = Environment.ProcessId,
                        StartedAtUtc            = _startedAtUtc,
                        CoreVersion             = typeof(AdminPipeServer).Assembly.GetName().Version?.ToString() ?? "unknown",
                        SessionInfoProviderKind = _sessionInfoProvider.GetType().Name,
                        SessionInfo             = sessionInfo,
                        ApprovalQueueLength     = _queueGate.QueueLength,
                        RateLimitEnabled        = _rateLimitEnabled,
                        HelperReachable         = _helperAvailable
                    };

                    await AdminChannel.WriteAsync(pipe, response, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                await Console.Error.WriteLineAsync($"[admin-pipe] {ex.GetType().Name}: {ex.Message}")
                    .ConfigureAwait(false);
            }
        }
    }
}
