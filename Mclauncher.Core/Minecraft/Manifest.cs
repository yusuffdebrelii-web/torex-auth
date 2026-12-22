using System.Text.Json;

namespace Mclauncher.Core.Minecraft;

public static class Manifests
{
    private const string ManifestUrl = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };

    public static async Task<VersionManifest> GetManifestAsync(string cacheDir, bool refresh, CancellationToken ct)
    {
        Directory.CreateDirectory(cacheDir);
        var cachePath = Path.Combine(cacheDir, "version_manifest_v2.json");

        if (!refresh && File.Exists(cachePath))
        {
            var age = DateTime.UtcNow - File.GetLastWriteTimeUtc(cachePath);
            if (age < TimeSpan.FromMinutes(30))
            {
                var cached = TryRead(cachePath);
                if (cached is not null) return cached;
            }
        }

        Exception? last = null;
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            try
            {
                ct.ThrowIfCancellationRequested();
                var text = await Net.GetStringAsync(ManifestUrl, ct, 30000).ConfigureAwait(false);
                var parsed = JsonSerializer.Deserialize<VersionManifest>(text, JsonOpts);
                if (parsed is null || parsed.Versions.Count == 0) throw new InvalidOperationException("Sürüm listesi boş döndü.");
                var tmp = cachePath + ".tmp";
                await File.WriteAllTextAsync(tmp, text, ct).ConfigureAwait(false);
                File.Move(tmp, cachePath, overwrite: true);
                return parsed;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                last = ex;
                if (attempt < 3)
                {
                    try
                    {
                        await Task.Delay(400 * attempt, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                }
            }
        }

        if (File.Exists(cachePath))
        {
            var fallback = TryRead(cachePath);
            if (fallback is not null) return fallback;
        }
        throw new InvalidOperationException($"Sürüm listesi alınamadı: {last?.Message ?? "bilinmeyen hata"}", last);
    }

    private static VersionManifest? TryRead(string path)
    {
        try
        {
            return JsonSerializer.Deserialize<VersionManifest>(File.ReadAllText(path), JsonOpts);
        }
        catch
        {
            return null;
        }
    }
}
