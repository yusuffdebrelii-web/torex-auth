using System.Text.Json;
using System.Text.Json.Serialization;

namespace Mclauncher.Core.Minecraft;

public sealed class VersionJson
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("type")] public string? Type { get; set; }
    [JsonPropertyName("mainClass")] public string? MainClass { get; set; }
    [JsonPropertyName("inheritsFrom")] public string? InheritsFrom { get; set; }
    [JsonPropertyName("minecraftArguments")] public string? MinecraftArguments { get; set; }
    [JsonPropertyName("arguments")] public VersionArguments? Arguments { get; set; }
    [JsonPropertyName("assetIndex")] public AssetIndexRef? AssetIndex { get; set; }
    [JsonPropertyName("assets")] public string? Assets { get; set; }
    [JsonPropertyName("downloads")] public VersionDownloads? Downloads { get; set; }
    [JsonPropertyName("libraries")] public List<Library> Libraries { get; set; } = [];
    [JsonPropertyName("javaVersion")] public JavaVersionRef? JavaVersion { get; set; }
    [JsonPropertyName("logging")] public LoggingConfig? Logging { get; set; }
    [JsonPropertyName("releaseTime")] public string? ReleaseTime { get; set; }
    [JsonPropertyName("time")] public string? Time { get; set; }

    public static VersionJson Parse(string json) =>
        JsonSerializer.Deserialize<VersionJson>(json, JsonOpts) ?? throw new InvalidOperationException("Sürüm JSON'u okunamadı.");

    public static VersionJson DeepClone(VersionJson value) =>
        JsonSerializer.Deserialize<VersionJson>(JsonSerializer.Serialize(value, JsonOpts), JsonOpts)!;

    /// <summary>parent (vanilla) + child (Fabric/Forge profili) birleşimi.</summary>
    public static VersionJson Merge(VersionJson parent, VersionJson child)
    {
        var merged = DeepClone(parent);
        merged.Id = string.IsNullOrEmpty(child.Id) ? parent.Id : child.Id;
        merged.Type = child.Type ?? parent.Type;
        merged.MainClass = child.MainClass ?? parent.MainClass;
        merged.InheritsFrom = null;
        merged.AssetIndex = child.AssetIndex ?? parent.AssetIndex;
        merged.Assets = child.Assets ?? parent.Assets;
        merged.Downloads = child.Downloads ?? parent.Downloads;
        merged.JavaVersion = child.JavaVersion ?? parent.JavaVersion;
        merged.Logging = child.Logging ?? parent.Logging;
        merged.MinecraftArguments = child.MinecraftArguments ?? parent.MinecraftArguments;
        merged.ReleaseTime = child.ReleaseTime ?? parent.ReleaseTime;
        merged.Time = child.Time ?? parent.Time;

        var game = new List<JsonElement>();
        if (parent.Arguments?.Game is not null) game.AddRange(parent.Arguments.Game);
        if (child.Arguments?.Game is not null) game.AddRange(child.Arguments.Game);
        var jvm = new List<JsonElement>();
        if (parent.Arguments?.Jvm is not null) jvm.AddRange(parent.Arguments.Jvm);
        if (child.Arguments?.Jvm is not null) jvm.AddRange(child.Arguments.Jvm);
        merged.Arguments = new VersionArguments { Game = game, Jvm = jvm };

        // Alt profil (Fabric) kütüphaneleri önceliklidir. Aynı group:artifact[:classifier]
        // için üst sürümdeki (vanilla) kütüphane atlanır; örn. Fabric'in yeni ASM'si
        // varken vanilla'nın eski ASM'si sınıf yoluna ikinci kez eklenmez.
        var libraries = new List<Library>();
        var childKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (child.Libraries is not null)
        {
            foreach (var lib in child.Libraries)
            {
                if (!string.IsNullOrWhiteSpace(lib.Name)) childKeys.Add(LibraryKey(lib.Name));
                libraries.Add(lib);
            }
        }
        if (parent.Libraries is not null)
        {
            foreach (var lib in parent.Libraries)
            {
                if (!string.IsNullOrWhiteSpace(lib.Name) && childKeys.Contains(LibraryKey(lib.Name))) continue;
                libraries.Add(lib);
            }
        }
        merged.Libraries = libraries;
        return merged;
    }

    /// <summary>Maven koordinatından sürümden bağımsız kimlik: group:artifact[:classifier].</summary>
    private static string LibraryKey(string name)
    {
        var parts = name.Split(':');
        if (parts.Length < 3) return name;
        var classifier = parts.Length > 3 ? parts[3] : "";
        return $"{parts[0]}:{parts[1]}:{classifier}";
    }
}

public sealed class VersionArguments
{
    [JsonPropertyName("game")] public List<JsonElement>? Game { get; set; }
    [JsonPropertyName("jvm")] public List<JsonElement>? Jvm { get; set; }
}

public sealed class AssetIndexRef
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("sha1")] public string? Sha1 { get; set; }
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("totalSize")] public long TotalSize { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
}

public sealed class VersionDownloads
{
    [JsonPropertyName("client")] public Artifact? Client { get; set; }
    [JsonPropertyName("server")] public Artifact? Server { get; set; }
}

public sealed class Artifact
{
    [JsonPropertyName("path")] public string? Path { get; set; }
    [JsonPropertyName("sha1")] public string? Sha1 { get; set; }
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
}

public sealed class Library
{
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("url")] public string? Url { get; set; }
    [JsonPropertyName("sha1")] public string? Sha1 { get; set; }
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("downloads")] public LibraryDownloads? Downloads { get; set; }
    [JsonPropertyName("natives")] public Dictionary<string, string>? Natives { get; set; }
    [JsonPropertyName("rules")] public List<Rule>? Rules { get; set; }
    [JsonPropertyName("extract")] public LibraryExtract? Extract { get; set; }
}

public sealed class LibraryDownloads
{
    [JsonPropertyName("artifact")] public Artifact? Artifact { get; set; }
    [JsonPropertyName("classifiers")] public Dictionary<string, Artifact>? Classifiers { get; set; }
}

public sealed class LibraryExtract
{
    [JsonPropertyName("exclude")] public List<string>? Exclude { get; set; }
}

public sealed class JavaVersionRef
{
    [JsonPropertyName("component")] public string? Component { get; set; }
    [JsonPropertyName("majorVersion")] public int MajorVersion { get; set; }
}

public sealed class LoggingConfig
{
    [JsonPropertyName("client")] public LoggingClient? Client { get; set; }
}

public sealed class LoggingClient
{
    [JsonPropertyName("argument")] public string? Argument { get; set; }
    [JsonPropertyName("file")] public LoggingFile? File { get; set; }
    [JsonPropertyName("type")] public string? Type { get; set; }
}

public sealed class LoggingFile
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("sha1")] public string? Sha1 { get; set; }
    [JsonPropertyName("size")] public long Size { get; set; }
    [JsonPropertyName("url")] public string? Url { get; set; }
}
