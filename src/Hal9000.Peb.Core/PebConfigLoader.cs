using System.Text.Json;
using Hal9000.Peb.Contracts;

namespace Hal9000.Peb.Core;

/// <summary>
/// Loads <see cref="PebConfig"/> from disk in priority order:
/// <list type="number">
///   <item><c>peb-config.json</c> adjacent to the executable (dev-build / local override).</item>
///   <item><c>%ProgramData%\HAL9000PEB\peb-config.json</c> (production installation).</item>
///   <item>Built-in defaults with the demo client seeded — and the defaults are written to
///         the local path so the operator can customise them.</item>
/// </list>
/// </summary>
public static class PebConfigLoader
{
    /// <summary>Path checked first: next to the running executable.</summary>
    public static readonly string LocalConfigPath =
        Path.Combine(AppContext.BaseDirectory, "peb-config.json");

    /// <summary>Path checked second: production ProgramData location.</summary>
    public static readonly string ProgramDataConfigPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "HAL9000PEB", "peb-config.json");

    /// <summary>
    /// Load configuration, falling back through the priority chain described above.
    /// Never throws; parse failures produce a warning on stderr and fall through to the next
    /// candidate.
    /// </summary>
    public static PebConfig LoadOrDefault()
    {
        PebConfig? cfg = TryLoadFromDisk();
        if (cfg is not null) return cfg;

        // 3. Seed defaults and write them locally so the operator can edit.
        PebConfig defaults = BuildDefault();
        TrySeedLocalFile(defaults);
        return defaults;
    }

    /// <summary>Fail-closed production loader. Installed services read only the protected
    /// ProgramData configuration and never honor an adjacent development override or seed a demo
    /// client.</summary>
    public static PebConfig LoadProduction()
    {
        if (!File.Exists(ProgramDataConfigPath))
            throw new InvalidOperationException(
                $"PRODUCTION_CONFIG_REQUIRED: '{ProgramDataConfigPath}' does not exist.");

        string json = File.ReadAllText(ProgramDataConfigPath);
        PebConfig config;
        try
        {
            config = JsonSerializer.Deserialize<PebConfig>(json, PebJson.Options)
                ?? throw new InvalidOperationException("Configuration deserialized to null.");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"PRODUCTION_CONFIG_INVALID: {ex.Message}", ex);
        }

        ProductionConfigValidator.ValidateOrThrow(config);
        return config;
    }

    /// <summary>
    /// Same read priority as <see cref="LoadOrDefault"/>, but never writes or ACLs anything —
    /// returns an in-memory default (unpersisted) if nothing is found on disk. Real bug found
    /// live on HAL9000 during Phase 6 verification: <c>--status</c> is meant to be a read-only
    /// diagnostic, but it called <see cref="LoadOrDefault"/> directly, which — the first time it
    /// ran against a fresh dev-build-tree checkout with no config yet present — silently seeded
    /// <c>peb-config.json</c> ACL'd to *the interactive diagnostic caller's own identity*
    /// (<see cref="PebAcl.ProtectConfigFile"/> grants full control only to the current process
    /// account, Administrators, and SYSTEM). The real Core service, running under its own virtual
    /// service account, then found that same file (adjacent-to-exe path is shared in the dev
    /// build tree) and was denied read access to it, crashing on startup. Diagnostics must never
    /// have a write side effect that can break the thing it's diagnosing.
    /// </summary>
    public static PebConfig LoadReadOnly() => TryLoadFromDisk() ?? BuildDefault();

    private static PebConfig? TryLoadFromDisk()
    {
        // 1. Local override (dev builds, per-workstation customisation).
        if (File.Exists(LocalConfigPath))
        {
            PebConfig? cfg = TryParse(LocalConfigPath, File.ReadAllText(LocalConfigPath));
            if (cfg is not null) return cfg;
        }

        // 2. Production installation.
        if (File.Exists(ProgramDataConfigPath))
        {
            PebConfig? cfg = TryParse(ProgramDataConfigPath, File.ReadAllText(ProgramDataConfigPath));
            if (cfg is not null) return cfg;
        }

        return null;
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    private static PebConfig? TryParse(string sourcePath, string json)
    {
        try
        {
            var cfg = JsonSerializer.Deserialize<PebConfig>(json, PebJson.Options);
            if (cfg is null)
            {
                Console.Error.WriteLine($"[config] {sourcePath}: deserialised to null — skipping.");
                return null;
            }

            // If the file contains no clients, seed the demo client so the broker is never stuck.
            if (cfg.Clients.Count == 0)
                cfg.Clients.AddRange(BuildDefault().Clients);

            return cfg;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(
                $"[config] Failed to parse '{sourcePath}': {ex.Message} — trying next source.");
            return null;
        }
    }

    private static PebConfig BuildDefault() => new()
    {
        Mode = "development",
        Clients =
        [
            new ClientRegistration
            {
                ClientId              = "demo-client",
                FriendlyName          = "PEB Demo Client",
                ExecutablePath        = "*",
                Publisher             = "HAL9000",
                SigningCertThumbprint = "DEV",
                Capabilities          =
                [
                    PebCapabilities.Preview,
                    PebCapabilities.Streaming,
                    PebCapabilities.PowerShell,
                    PebCapabilities.Cmd,
                    PebCapabilities.Native
                ],
                MinVersion = "0.0.0",
                Enabled    = true
            }
        ]
    };

    private static void TrySeedLocalFile(PebConfig config)
    {
        try
        {
            var indented = new JsonSerializerOptions(PebJson.Options) { WriteIndented = true };
            File.WriteAllText(LocalConfigPath, JsonSerializer.Serialize(config, indented));
            Console.WriteLine($"[config] Seeded default configuration: {LocalConfigPath}");

            // Phase 4 (design §7.11): a medium-IL process — including an AI client — must not be
            // able to tamper with its own Client Registry. Best-effort; never blocks startup.
            PebAcl.ProtectConfigFile(LocalConfigPath);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[config] Could not write default config: {ex.Message}");
        }
    }
}
