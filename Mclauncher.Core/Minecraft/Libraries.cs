using System.IO.Compression;

namespace Mclauncher.Core.Minecraft;

public sealed record NativeJar(string Path, List<string> Exclude);

public sealed record ResolvedLibraries(List<DownloadItem> Downloads, List<string> Classpath, List<NativeJar> NativeJars);

public static class Libraries
{
    public static string MavenToPath(string name, string? classifier = null)
    {
        var parts = name.Split(':');
        if (parts.Length < 3) return name.Replace(':', '/');
        var group = parts[0].Replace('.', '/');
        var artifact = parts[1];
        var version = parts[2];
        var cls = classifier ?? (parts.Length > 3 ? parts[3] : null);
        var file = cls is null ? $"{artifact}-{version}.jar" : $"{artifact}-{version}-{cls}.jar";
        return $"{group}/{artifact}/{version}/{file}";
    }

    public static ResolvedLibraries ResolveLibraries(List<Library> libraries, string librariesDir)
    {
        var downloads = new List<DownloadItem>();
        var classpath = new List<string>();
        var seenClasspath = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var nativeJars = new List<NativeJar>();
        var osName = Rules.CurrentOsName();

        foreach (var lib in libraries)
        {
            if (!Rules.RulesAllow(lib.Rules)) continue;
            if (string.IsNullOrWhiteSpace(lib.Name)) continue;

            // Native sınıflandırıcı (lwjgl vb.)
            if (lib.Natives is not null && lib.Natives.TryGetValue(osName, out var classifier) && !string.IsNullOrEmpty(classifier))
            {
                if (lib.Downloads?.Classifiers is not null &&
                    lib.Downloads.Classifiers.TryGetValue(classifier, out var nativeArt) &&
                    nativeArt is not null &&
                    !string.IsNullOrEmpty(nativeArt.Url))
                {
                    var rel = string.IsNullOrEmpty(nativeArt.Path) ? MavenToPath(lib.Name, classifier) : nativeArt.Path!;
                    var dest = ToFullPath(librariesDir, rel);
                    downloads.Add(new DownloadItem(nativeArt.Url!, dest, nativeArt.Sha1, null, nativeArt.Size));
                    nativeJars.Add(new NativeJar(dest, lib.Extract?.Exclude ?? []));
                }
            }

            // Ana artifact
            var artifact = lib.Downloads?.Artifact;
            if (artifact is not null)
            {
                if (string.IsNullOrEmpty(artifact.Url)) continue;
                var rel = string.IsNullOrEmpty(artifact.Path) ? MavenToPath(lib.Name) : artifact.Path!;
                var dest = ToFullPath(librariesDir, rel);
                downloads.Add(new DownloadItem(artifact.Url!, dest, artifact.Sha1, null, artifact.Size));
                if (seenClasspath.Add(dest)) classpath.Add(dest);
                continue;
            }

            // Fabric / Forge tarzı: downloads yok, url + name var
            if (lib.Downloads is null && lib.Url is not null)
            {
                if (lib.Url.Length == 0) continue;
                var baseUrl = lib.Url.EndsWith('/') ? lib.Url : lib.Url + "/";
                var rel = MavenToPath(lib.Name);
                var dest = ToFullPath(librariesDir, rel);
                downloads.Add(new DownloadItem(baseUrl + rel, dest, lib.Sha1, null, lib.Size));
                if (seenClasspath.Add(dest)) classpath.Add(dest);
            }
        }

        return new ResolvedLibraries(downloads, classpath, nativeJars);
    }

    private static string ToFullPath(string root, string relative) =>
        Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar));

    public static void ExtractNatives(List<NativeJar> nativeJars, string nativesDir)
    {
        Directory.CreateDirectory(nativesDir);
        var root = Path.GetFullPath(nativesDir);
        var rootPrefix = root.EndsWith(Path.DirectorySeparatorChar) ? root : root + Path.DirectorySeparatorChar;

        // Eski dosyaları temizle (sürüm değişiminde bayat native kalmasın)
        try
        {
            foreach (var file in Directory.EnumerateFiles(root)) File.Delete(file);
        }
        catch
        {
            // kilitli dosya olabilir; devam et
        }

        foreach (var native in nativeJars)
        {
            if (!File.Exists(native.Path)) continue;
            try
            {
                using var zip = ZipFile.OpenRead(native.Path);
                foreach (var entry in zip.Entries)
                {
                    var name = entry.FullName.Replace('\\', '/');
                    if (name.EndsWith('/') || string.IsNullOrEmpty(entry.Name)) continue;
                    if (name.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase)) continue;
                    if (IsExcluded(name, native.Exclude)) continue;

                    var dest = Path.GetFullPath(Path.Combine(root, name.Replace('/', Path.DirectorySeparatorChar)));
                    if (!dest.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase)) continue; // zip-slip koruması
                    var dir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                    entry.ExtractToFile(dest, overwrite: true);
                }
            }
            catch (InvalidDataException)
            {
                // bozuk native arşivi → atla
            }
        }
    }

    private static bool IsExcluded(string name, List<string> excludes)
    {
        foreach (var prefix in excludes)
        {
            if (string.IsNullOrEmpty(prefix)) continue;
            if (name.StartsWith(prefix.Replace('\\', '/'), StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
