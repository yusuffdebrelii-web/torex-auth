using System.Text.Json;

namespace Mclauncher.Core.Minecraft;

public static class Fabric
{
    private const string MetaBase = "https://meta.fabricmc.net/v2/versions/loader";

    private sealed class LoaderEntry
    {
        public LoaderInfo? Loader { get; set; }
    }

    private sealed class LoaderInfo
    {
        public string? Version { get; set; }
        public bool Stable { get; set; }
    }

    public static async Task<IReadOnlyList<FabricLoaderInfo>> GetLoadersAsync(string mcVersion, CancellationToken ct)
    {
        var url = $"{MetaBase}/{Uri.EscapeDataString(mcVersion)}";
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(20000);
        using var res = await Net.Http.GetAsync(url, cts.Token).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            if ((int)res.StatusCode is 400 or 404) return [];
            throw new HttpRequestException($"Fabric sürüm listesi alınamadı (HTTP {(int)res.StatusCode}).");
        }
        var text = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        var entries = JsonSerializer.Deserialize<List<LoaderEntry>>(text, new JsonSerializerOptions(JsonSerializerDefaults.Web)) ?? [];
        var list = new List<FabricLoaderInfo>();
        foreach (var e in entries)
        {
            if (e.Loader?.Version is { Length: > 0 } v) list.Add(new FabricLoaderInfo(v, e.Loader.Stable));
        }
        return list;
    }

    public static async Task<VersionJson> GetProfileAsync(string mcVersion, string loaderVersion, CancellationToken ct)
    {
        var url = $"{MetaBase}/{Uri.EscapeDataString(mcVersion)}/{Uri.EscapeDataString(loaderVersion)}/profile/json";
        var text = await Net.GetStringAsync(url, ct, 30000).ConfigureAwait(false);
        var profile = VersionJson.Parse(text);
        if (string.IsNullOrEmpty(profile.Id)) profile.Id = $"fabric-loader-{loaderVersion}-{mcVersion}";
        if (string.IsNullOrEmpty(profile.InheritsFrom)) profile.InheritsFrom = mcVersion;
        return profile;
    }
}
