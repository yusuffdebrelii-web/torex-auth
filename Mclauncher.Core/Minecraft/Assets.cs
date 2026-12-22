using System.Text.Json;

namespace Mclauncher.Core.Minecraft;

public static class Assets
{
    public const string ResourcesBase = "https://resources.download.minecraft.net";

    private sealed class AssetIndex
    {
        public Dictionary<string, AssetObject>? Objects { get; set; }
    }

    private sealed class AssetObject
    {
        public string Hash { get; set; } = "";
        public long Size { get; set; }
    }

    public static async Task EnsureAssetsAsync(
        VersionJson version,
        string gameDir,
        Action<DownloadProgress>? onProgress,
        CancellationToken ct)
    {
        var index = version.AssetIndex;
        if (index is null || string.IsNullOrEmpty(index.Id)) return;

        var assetsDir = Path.Combine(gameDir, "assets");
        var indexesDir = Path.Combine(assetsDir, "indexes");
        var objectsDir = Path.Combine(assetsDir, "objects");
        Directory.CreateDirectory(indexesDir);
        Directory.CreateDirectory(objectsDir);

        var indexPath = Path.Combine(indexesDir, index.Id + ".json");
        if (!string.IsNullOrEmpty(index.Url))
        {
            await Downloader.DownloadFilesAsync(
                [new DownloadItem(index.Url, indexPath, index.Sha1, null, index.Size)],
                null,
                ct).ConfigureAwait(false);
        }

        if (!File.Exists(indexPath)) return;
        var indexJson = JsonSerializer.Deserialize<AssetIndex>(
            await File.ReadAllTextAsync(indexPath, ct).ConfigureAwait(false),
            new JsonSerializerOptions(JsonSerializerDefaults.Web));
        var objects = indexJson?.Objects;
        if (objects is null || objects.Count == 0) return;

        var items = new List<DownloadItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (_, obj) in objects)
        {
            var hash = (obj.Hash ?? "").ToLowerInvariant();
            if (hash.Length < 3 || !seen.Add(hash)) continue;
            var sub = hash[..2];
            items.Add(new DownloadItem(
                $"{ResourcesBase}/{sub}/{hash}",
                Path.Combine(objectsDir, sub, hash),
                hash,
                null,
                obj.Size));
        }

        await Downloader.DownloadFilesAsync(items, onProgress, ct).ConfigureAwait(false);

        // Eski sürümler: sanal (virtual) veya resources klasörüne kopyalama
        var virtualMode = index.Id is "legacy" || version.Assets is "legacy";
        var legacyResources = index.Id is "pre-1.6" || version.Assets is "pre-1.6" or "map_to_resources";
        if (!virtualMode && !legacyResources) return;

        var virtualRoot = Path.Combine(assetsDir, "virtual", index.Id);
        var resourcesRoot = Path.Combine(gameDir, "resources");
        foreach (var (name, obj) in objects)
        {
            var hash = (obj.Hash ?? "").ToLowerInvariant();
            if (hash.Length < 3) continue;
            var source = Path.Combine(objectsDir, hash[..2], hash);
            if (!File.Exists(source)) continue;

            if (virtualMode) CopyAsset(source, Path.Combine(virtualRoot, name.Replace('/', Path.DirectorySeparatorChar)), virtualRoot, obj.Size);
            if (legacyResources) CopyAsset(source, Path.Combine(resourcesRoot, name.Replace('/', Path.DirectorySeparatorChar)), resourcesRoot, obj.Size);
        }
    }

    private static void CopyAsset(string source, string dest, string root, long size)
    {
        try
        {
            var fullRoot = Path.GetFullPath(root);
            var rootPrefix = fullRoot.EndsWith(Path.DirectorySeparatorChar) ? fullRoot : fullRoot + Path.DirectorySeparatorChar;
            var fullDest = Path.GetFullPath(dest);
            if (!fullDest.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)) return; // yol kaçışı koruması
            var info = new FileInfo(source);
            if (File.Exists(fullDest) && new FileInfo(fullDest).Length == info.Length) return;
            var dir = Path.GetDirectoryName(fullDest);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.Copy(source, fullDest, overwrite: true);
        }
        catch
        {
            // kopyalanamayan tek asset tüm süreci durdurmasın
        }
    }
}
