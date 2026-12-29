using System.Text.Json;
using System.Text.Json.Nodes;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Installer;

/// <summary>Validate before service mutation; preserve operator settings and a protected backup.</summary>
internal static class ConfigDeployer
{
    internal sealed record PreparedConfig(byte[]? OriginalBytes, string Json);

    internal static PreparedConfig PrepareTransition(TransitionResult transition,
        string configPath, string? templatePath, string bridgeExePath, string signerThumbprint, string publisher,
        string allowedUserSid, string version)
    {
        if (transition.AlreadyInstalled) throw new InvalidOperationException("Same-version overwrite is not authorized.");
        PreparedConfig prepared = Prepare(configPath, templatePath, bridgeExePath, signerThumbprint, publisher, allowedUserSid, version);
        if ((prepared.OriginalBytes is null) != (transition.OriginalConfig is null) ||
            (prepared.OriginalBytes is not null && !prepared.OriginalBytes.AsSpan().SequenceEqual(transition.OriginalConfig)))
            throw new InvalidOperationException("Configuration changed after signer-transition validation.");
        return prepared;
    }

    internal static PreparedConfig Prepare(
        string configPath, string? templatePath, string bridgeExePath,
        string signerThumbprint, string publisher, string allowedUserSid, string version)
    {
        byte[]? original = File.Exists(configPath) ? File.ReadAllBytes(configPath) : null;
        if (original is null && templatePath is null)
            throw new InvalidOperationException("Fresh installation requires the production config template.");

        JsonObject root;
        try
        {
            byte[] bytes = original ?? File.ReadAllBytes(templatePath!);
            root = JsonSerializer.Deserialize<JsonObject>(bytes, PebJson.Options)
                ?? throw new InvalidOperationException("Configuration must be a JSON object.");
            // Reject insecure existing registrations BEFORE updating the managed client.
            if (original is not null) Validate(root);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            throw new InvalidOperationException($"Configuration '{configPath}' is incompatible: {ex.Message}", ex);
        }

        if (original is null) root["auditDirectory"] = ProgramDataProvisioner.DataDirectory;
        JsonArray clients = root["clients"]?.AsArray()
            ?? throw new InvalidOperationException("Configuration requires a clients array.");
        JsonObject? managed = clients.OfType<JsonObject>().SingleOrDefault(client =>
            string.Equals((string?)client["clientId"], "claude-code-bridge", StringComparison.OrdinalIgnoreCase));
        if (managed is null)
        {
            managed = JsonSerializer.SerializeToNode(new ClientRegistration
            {
                ClientId = "claude-code-bridge", FriendlyName = "Claude Code Bridge",
                ExecutablePath = bridgeExePath, Publisher = publisher, AllowedUserSid = allowedUserSid,
                SigningCertThumbprint = signerThumbprint, MinVersion = version,
                Capabilities = [PebCapabilities.Preview, PebCapabilities.Streaming,
                    PebCapabilities.PowerShell, PebCapabilities.Cmd, PebCapabilities.Native],
                Enabled = true
            }, PebJson.Options)!.AsObject();
            clients.Add(managed);
        }
        else
        {
            if (Version.Parse((string)managed["minVersion"]!) > Version.Parse(version))
                throw new InvalidOperationException("Managed client minimum version exceeds this release; refusing to weaken its version restriction.");
            // Preserve enabled state, capability restrictions, friendly name and unknown fields.
            managed["executablePath"] = bridgeExePath;
            managed["publisher"] = publisher;
            managed["signingCertThumbprint"] = signerThumbprint;
            managed["allowedUserSid"] = allowedUserSid;
            managed["minVersion"] = version;
        }
        Validate(root);
        return new PreparedConfig(original, root.ToJsonString(new JsonSerializerOptions(PebJson.Options) { WriteIndented = true }));
    }

    private static void Validate(JsonObject root)
    {
        PebConfig config = root.Deserialize<PebConfig>(new JsonSerializerOptions(PebJson.Options)
        {
            RespectNullableAnnotations = true
        }) ?? throw new InvalidOperationException("Configuration is null.");
        if (config.Clients.Any(client => client is null || client.Capabilities is null))
            throw new InvalidOperationException("Client registrations and their capabilities cannot be null.");
        ProductionConfigValidator.ValidateOrThrow(config);
    }

    internal static string? Commit(string configPath, PreparedConfig prepared, Action<string> protectFile)
    {
        byte[]? current = File.Exists(configPath) ? File.ReadAllBytes(configPath) : null;
        if ((current is null) != (prepared.OriginalBytes is null) ||
            (current is not null && !current.AsSpan().SequenceEqual(prepared.OriginalBytes)))
            throw new InvalidOperationException("Production configuration changed after validation; refusing replacement.");

        string? backup = null;
        if (current is not null)
        {
            backup = configPath + ".preupgrade-" + Guid.NewGuid().ToString("N") + ".json";
            WriteProtected(backup, current, protectFile);
            Console.WriteLine($"[installer] Protected prior config: {backup}");
        }
        string temporary = configPath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            WriteProtected(temporary, System.Text.Encoding.UTF8.GetBytes(prepared.Json), protectFile);
            File.Move(temporary, configPath, overwrite: prepared.OriginalBytes is not null);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
        Console.WriteLine($"[installer] Production config reconciled: {configPath}");
        return backup;
    }

    private static void WriteProtected(string path, byte[] bytes, Action<string> protectFile)
    {
        // Protect the empty file BEFORE any configuration bytes are written.
        using (FileStream empty = new(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { }
        protectFile(path);
        File.WriteAllBytes(path, bytes);
    }
}
