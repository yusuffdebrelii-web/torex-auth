using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Mclauncher.Core.Minecraft;

public sealed record JavaInfo(string Path, int Major, string Version);

public static class JavaRuntime
{
    private static readonly ConcurrentDictionary<string, JavaInfo?> Cache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Regex VersionRegex = new("version\\s+\"([^\"]+)\"", RegexOptions.IgnoreCase);
    private static readonly Regex BareVersionRegex = new(@"^(?:openjdk|java)?\s*(\d+(?:\.\d+)*)", RegexOptions.IgnoreCase);

    private sealed class JavaMeta
    {
        public string? Path { get; set; }
    }

    public static async Task<JavaInfo?> InspectAsync(string path, CancellationToken ct = default)
    {
        var exe = ResolveExe(path);
        if (exe is null) return null;
        if (Cache.TryGetValue(exe, out var cached)) return cached;

        var info = await InspectCoreAsync(exe, ct).ConfigureAwait(false);
        if (!ct.IsCancellationRequested) Cache[exe] = info;
        return info;
    }

    private static string? ResolveExe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var p = path.Trim().Trim('"');
        try
        {
            if (Directory.Exists(p))
            {
                var direct = Path.Combine(p, "bin", OperatingSystem.IsWindows() ? "java.exe" : "java");
                if (File.Exists(direct)) return Path.GetFullPath(direct);
                var found = Directory.EnumerateFiles(p, OperatingSystem.IsWindows() ? "java.exe" : "java", SearchOption.AllDirectories)
                    .OrderBy(x => x.Length).FirstOrDefault();
                return found is null ? null : Path.GetFullPath(found);
            }
            if (File.Exists(p)) return Path.GetFullPath(p);
        }
        catch
        {
            // geçersiz yol
        }
        return null;
    }

    private static async Task<JavaInfo?> InspectCoreAsync(string exe, CancellationToken ct)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-version");
            using var p = Process.Start(psi);
            if (p is null) return null;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(8000);
            try
            {
                await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    p.Kill(entireProcessTree: true);
                }
                catch
                {
                    // yok say
                }
                return null;
            }
            var text = (await stdout.ConfigureAwait(false)) + "\n" + (await stderr.ConfigureAwait(false));
            var match = VersionRegex.Match(text);
            var version = match.Success ? match.Groups[1].Value : "";
            if (version.Length == 0)
            {
                var bare = BareVersionRegex.Match(text.Trim());
                if (bare.Success) version = bare.Groups[1].Value;
            }
            if (version.Length == 0) return null;
            var major = ParseMajor(version);
            if (major <= 0) return null;
            return new JavaInfo(exe, major, version);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static int ParseMajor(string version)
    {
        var parts = version.Split('.', '_', '-', '+');
        if (parts.Length >= 2 && parts[0] == "1")
        {
            return int.TryParse(parts[1], out var legacy) ? legacy : 0;
        }
        var digits = new string(version.TakeWhile(char.IsDigit).ToArray());
        return int.TryParse(digits, out var major) ? major : 0;
    }

    public static async Task<List<JavaInfo>> FindSystemJavasAsync(CancellationToken ct = default)
    {
        var candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddFile(string? file)
        {
            try
            {
                if (!string.IsNullOrWhiteSpace(file) && File.Exists(file)) candidates.Add(Path.GetFullPath(file));
            }
            catch
            {
                // yok say
            }
        }

        void AddUnderRoot(string? root, string pattern)
        {
            if (string.IsNullOrWhiteSpace(root)) return;
            try
            {
                if (!Directory.Exists(root)) return;
                foreach (var dir in Directory.EnumerateDirectories(root, pattern))
                {
                    foreach (var rel in new[] { "bin/java.exe", "Contents/Home/bin/java" })
                        AddFile(Path.Combine(dir, rel.Replace('/', Path.DirectorySeparatorChar)));
                }
            }
            catch
            {
                // erişilemeyen klasör
            }
        }

        var exeName = OperatingSystem.IsWindows() ? "java.exe" : "java";

        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        if (!string.IsNullOrWhiteSpace(javaHome)) AddFile(Path.Combine(javaHome, "bin", exeName));

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            AddFile(Path.Combine(dir.Trim(), exeName));

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        if (OperatingSystem.IsWindows())
        {
            AddUnderRoot(Path.Combine(programFiles, "Java"), "*");
            AddUnderRoot(Path.Combine(programFiles, "Eclipse Adoptium"), "*");
            AddUnderRoot(Path.Combine(programFiles, "Microsoft"), "jdk*");
            AddUnderRoot(Path.Combine(programFiles, "Zulu"), "*");
            AddUnderRoot(Path.Combine(programFiles, "BellSoft"), "*");
            AddUnderRoot(Path.Combine(programFiles, "Amazon Corretto"), "*");
            AddUnderRoot(Path.Combine(programFiles, "AdoptOpenJDK"), "*");
            AddUnderRoot(Path.Combine(programFiles, "Semeru"), "*");
            AddUnderRoot(Path.Combine(programFilesX86, "Java"), "*");
            AddUnderRoot(Path.Combine(localAppData, "Programs", "Eclipse Adoptium"), "*");
            AddFile(Path.Combine(programFiles, "Common Files", "Oracle", "Java", "javapath", exeName));
        }

        var results = new ConcurrentBag<JavaInfo>();
        await Parallel.ForEachAsync(
            candidates,
            new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct },
            async (path, token) =>
            {
                var info = await InspectAsync(path, token).ConfigureAwait(false);
                if (info is not null) results.Add(info);
            }).ConfigureAwait(false);

        return results
            .GroupBy(j => j.Path, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .OrderByDescending(j => j.Major)
            .ToList();
    }

    public static async Task<JavaInfo> EnsureJavaAsync(
        int requiredMajor,
        string javaOverride,
        string cacheDir,
        string runtimeDir,
        Action<long, long, string?>? onProgress,
        Action<string>? log,
        CancellationToken ct)
    {
        if (!string.IsNullOrWhiteSpace(javaOverride))
        {
            var custom = await InspectAsync(javaOverride, ct).ConfigureAwait(false);
            if (custom is not null)
            {
                log?.Invoke($"Seçili Java kullanılıyor: {custom.Version} ({custom.Path})");
                return custom;
            }
            log?.Invoke("Ayarlardaki Java geçersiz; otomatik Java aranıyor.");
        }

        Directory.CreateDirectory(runtimeDir);
        var metaPath = Path.Combine(runtimeDir, $"temurin-{requiredMajor}.json");
        if (File.Exists(metaPath))
        {
            try
            {
                var meta = JsonSerializer.Deserialize<JavaMeta>(File.ReadAllText(metaPath), new JsonSerializerOptions(JsonSerializerDefaults.Web));
                if (!string.IsNullOrEmpty(meta?.Path) && File.Exists(meta.Path))
                {
                    var cached = await InspectAsync(meta.Path, ct).ConfigureAwait(false);
                    if (cached is not null && cached.Major >= requiredMajor)
                    {
                        log?.Invoke($"İndirilmiş Java kullanılıyor: {cached.Version} ({cached.Path})");
                        return cached;
                    }
                }
            }
            catch
            {
                // bozuk meta → yeniden kur
            }
        }

        var system = await FindSystemJavasAsync(ct).ConfigureAwait(false);
        var suitable = system.Where(j => j.Major >= requiredMajor).OrderBy(j => j.Major).FirstOrDefault();
        if (suitable is not null)
        {
            log?.Invoke($"Sistemdeki Java kullanılıyor: {suitable.Version} ({suitable.Path})");
            return suitable;
        }

        log?.Invoke($"Sistemde Java {requiredMajor} bulunamadı; Eclipse Temurin JRE {requiredMajor} indiriliyor…");
        var apiUrl = $"https://api.adoptium.net/v3/assets/latest/{requiredMajor}/hotspot?architecture=x64&image_type=jre&os=windows&vendor=eclipse";
        var apiJson = await Net.GetStringAsync(apiUrl, ct, 30000).ConfigureAwait(false);

        string? link = null, checksum = null, fileName = null;
        long size = 0;
        using (var doc = JsonDocument.Parse(apiJson))
        {
            if (doc.RootElement.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in doc.RootElement.EnumerateArray())
                {
                    if (!asset.TryGetProperty("binary", out var bin) || !bin.TryGetProperty("package", out var pkg)) continue;
                    if (!pkg.TryGetProperty("link", out var linkEl)) continue;
                    link = linkEl.GetString();
                    checksum = pkg.TryGetProperty("checksum", out var cs) ? cs.GetString() : null;
                    fileName = pkg.TryGetProperty("name", out var nm) ? nm.GetString() : null;
                    size = pkg.TryGetProperty("size", out var sz) && sz.TryGetInt64(out var s) ? s : 0;
                    if (!string.IsNullOrEmpty(link)) break;
                }
            }
        }
        if (string.IsNullOrEmpty(link))
            throw new InvalidOperationException($"Java {requiredMajor} indirilemedi: uygun Eclipse Temurin paketi bulunamadı.");

        var safeName = Path.GetFileName(string.IsNullOrWhiteSpace(fileName) ? $"temurin-{requiredMajor}.zip" : fileName);
        var zipDir = Path.Combine(cacheDir, "java");
        Directory.CreateDirectory(zipDir);
        var zipPath = Path.Combine(zipDir, safeName);

        await Downloader.DownloadFilesAsync(
            [new DownloadItem(link, zipPath, null, checksum, size)],
            p => onProgress?.Invoke(p.Done, p.Total, safeName),
            ct).ConfigureAwait(false);

        log?.Invoke($"Java {requiredMajor} arşivi çıkarılıyor…");
        var targetDir = Path.Combine(runtimeDir, $"temurin-{requiredMajor}");
        try
        {
            if (Directory.Exists(targetDir)) Directory.Delete(targetDir, recursive: true);
        }
        catch
        {
            // kilitli dosya varsa üzerine yazmayı dene
        }
        Directory.CreateDirectory(targetDir);
        await Task.Run(() => ZipFile.ExtractToDirectory(zipPath, targetDir, overwriteFiles: true), ct).ConfigureAwait(false);

        var javaExe = Directory.EnumerateFiles(targetDir, "java.exe", SearchOption.AllDirectories)
            .OrderBy(p => p.Length)
            .FirstOrDefault(p => p.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase))
            ?? Directory.EnumerateFiles(targetDir, "java.exe", SearchOption.AllDirectories).FirstOrDefault();
        if (javaExe is null) throw new InvalidOperationException($"Java {requiredMajor} arşivinde java.exe bulunamadı.");

        var info = await InspectAsync(javaExe, ct).ConfigureAwait(false)
                   ?? throw new InvalidOperationException($"İndirilen Java {requiredMajor} çalıştırılamadı.");
        await File.WriteAllTextAsync(metaPath, JsonSerializer.Serialize(new JavaMeta { Path = info.Path }), ct).ConfigureAwait(false);
        log?.Invoke($"Temurin JRE indirildi: {info.Version} ({info.Path})");
        return info;
    }
}
