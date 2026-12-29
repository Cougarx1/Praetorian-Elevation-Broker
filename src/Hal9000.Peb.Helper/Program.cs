using Hal9000.Peb.Helper;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using System.Security.Principal;
using Hal9000.Peb.Windows;

// Phase 4: generic host + Windows Service integration. AddWindowsService() only changes
// behaviour when actually started by the Service Control Manager (production, after
// Hal9000.Peb.Installer registers "HAL9000PEB.Helper" under LocalSystem). Any other way this is
// launched — `dotnet run`, double-click, a debugger — it behaves exactly like the Phase 2c
// console app, including Ctrl+C shutdown via the host's default lifetime.
if (WindowsServiceHelpers.IsWindowsService())
    ProcessIdentityAccess.GrantQueryAccess(new[] {
        (SecurityIdentifier)new NTAccount("NT SERVICE", "HAL9000PEB.Core")
            .Translate(typeof(SecurityIdentifier)) });

HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "HAL9000PEB.Helper");
builder.Services.AddHostedService<HelperHostedService>();

using IHost host = builder.Build();
await host.RunAsync();
