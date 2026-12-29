using System.Text.Json;
using System.Text.Json.Serialization;

namespace Hal9000.Peb.Contracts;

/// <summary>Shared JSON serialization settings for the client-facing wire protocol.</summary>
public static class PebJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowDuplicateProperties = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };
}
