using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace Mclauncher.Core.Minecraft;

public sealed class LaunchOptions
{
    public required string GameDir { get; init; }
    public required string CacheDir { get; init; }
    public required string RuntimeDir { get; init; }
    public required string LauncherVersion { get; init; }
    public required string McVersion { get; init; }
    public string? FabricLoader { get; init; }
    public required string Username { get; init; }
    public required string Uuid { get; init; }
    public int RamMb { get; init; } = 2048;
    public int Width { get; init; } = 854;
    public int Height { get; init; } = 480;
    public string JvmArgs { get; init; } = "";
    public string JavaPath { get; init; } = "";
    public string ServerAddress { get; init; } = "";
    public required Action<LaunchEvent> Emit { get; init; }
    public required CancellationToken Ct { get; init; }
}

public static class Launcher
{
    private static readonly Regex PlaceholderRegex = new(@"\$\{([^}]+)\}", RegexOptions.Compiled);

    public static async Task<Process> LaunchAsync(LaunchOptions o)
    {
        var emit = o.Emit;
        var ct = o.Ct;
        void State(LaunchPhase phase) => emit(new LaunchStateEvent(phase));
        void Log(string line) => emit(new LaunchLogEvent(line, "system"));
        void Progress(string phase, string label, long done = 0, long total = 0, int filesDone = 0, int filesTotal = 0, string? detail = null) =>
            emit(new LaunchProgressEvent(new ProgressInfo(phase, label, done, total, filesDone, filesTotal, detail)));

        ct.ThrowIfCancellationRequested();
        State(LaunchPhase.Preparing);
        Progress("preparing", "Sürüm bilgileri alınıyor…");

        // Hazırlık (indirme/doğrulama) ilerlemesini mevcut LaunchEvent akışına çevir.
        var prepared = await GamePreparer.PrepareAsync(new PrepareOptions
        {
            GameDir = o.GameDir,
            CacheDir = o.CacheDir,
            RuntimeDir = o.RuntimeDir,
            McVersion = o.McVersion,
            FabricLoader = o.FabricLoader,
            JavaPath = o.JavaPath,
            Ct = ct,
            OnUpdate = u =>
            {
                if (u.LogLine is not null) Log(u.LogLine);
                var active = u.Stages.FirstOrDefault(s => s.Status == PrepareStageStatus.Active);
                if (active is null) return;
                switch (active.Id)
                {
                    case "profile":
                        State(LaunchPhase.Preparing);
                        Progress("preparing", "Sürüm bilgileri alınıyor…");
                        break;
                    case "client":
                        State(LaunchPhase.Preparing);
                        Progress("preparing", "İstemci (client.jar) indiriliyor…", active.Done, active.Total, active.FilesDone, active.FilesTotal,
                            active.FilesTotal > 0 ? $"{active.FilesDone}/{active.FilesTotal} dosya" : null);
                        break;
                    case "fabric":
                        State(LaunchPhase.Fabric);
                        Progress("fabric", "Fabric profili alınıyor…");
                        break;
                    case "libraries":
                        State(LaunchPhase.Libraries);
                        Progress("libraries", "Kütüphaneler indiriliyor…", active.Done, active.Total, active.FilesDone, active.FilesTotal,
                            active.FilesTotal > 0 ? $"{active.FilesDone}/{active.FilesTotal} dosya" : null);
                        break;
                    case "assets":
                        State(LaunchPhase.Assets);
                        Progress("assets", "Varlıklar (assets) indiriliyor…", active.Done, active.Total, active.FilesDone, active.FilesTotal,
                            active.FilesTotal > 0 ? $"{active.FilesDone}/{active.FilesTotal} dosya" : null);
                        break;
                    case "java":
                        State(LaunchPhase.Java);
                        Progress("java", $"{active.Label} indiriliyor…", active.Done, active.Total, active.FilesDone, active.FilesTotal, active.Detail);
                        break;
                }
            }
        }).ConfigureAwait(false);

        var launchVersion = prepared.Version;
        var resolved = prepared.Resolved;

        // ---- Argümanlar ----
        State(LaunchPhase.Launching);
        Progress("launching", "Oyun başlatılıyor…");

        var classpath = new List<string>(resolved.Classpath) { prepared.ClientJarPath };
        var classpathStr = string.Join(Path.PathSeparator, classpath);
        var indexId = launchVersion.AssetIndex?.Id ?? launchVersion.Assets ?? "legacy";

        var vars = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["auth_player_name"] = o.Username,
            ["version_name"] = prepared.LaunchId,
            ["game_directory"] = o.GameDir,
            ["assets_root"] = Path.Combine(o.GameDir, "assets"),
            ["game_assets"] = Path.Combine(o.GameDir, "assets", "virtual", indexId),
            ["assets_index_name"] = indexId,
            ["auth_uuid"] = o.Uuid,
            ["auth_access_token"] = "0",
            ["auth_session"] = $"token:0:{o.Uuid}",
            ["user_type"] = "legacy",
            ["version_type"] = string.IsNullOrEmpty(launchVersion.Type) ? "release" : launchVersion.Type!,
            ["user_properties"] = "{}",
            ["clientid"] = "0",
            ["auth_xuid"] = "0",
            ["launcher_name"] = "MCLAUNCHER",
            ["launcher_version"] = o.LauncherVersion,
            ["classpath"] = classpathStr,
            ["classpath_separator"] = Path.PathSeparator.ToString(),
            ["library_directory"] = prepared.LibrariesDir,
            ["natives_directory"] = prepared.NativesDir,
            ["resolution_width"] = o.Width.ToString(),
            ["resolution_height"] = o.Height.ToString(),
            ["primary_jar"] = prepared.ClientJarPath
        };

        string Replace(string value) =>
            PlaceholderRegex.Replace(value, m => vars.TryGetValue(m.Groups[1].Value, out var v) ? v : m.Value);

        var jvm = new List<string>();
        if (launchVersion.Arguments?.Jvm is { Count: > 0 } jvmEntries)
        {
            Rules.ExpandArguments(jvmEntries, Replace, jvm);
        }
        else
        {
            jvm.Add($"-Djava.library.path={prepared.NativesDir}");
            jvm.Add("-Dminecraft.launcher.brand=${launcher_name}");
            jvm.Add("-Dminecraft.launcher.version=${launcher_version}");
            jvm.Add("-cp");
            jvm.Add(classpathStr);
        }

        var versionJvm = new List<string>();
        foreach (var a in jvm) versionJvm.Add(Replace(a));

        var logFile = launchVersion.Logging?.Client?.File;
        if (logFile is not null && prepared.LogConfigPath is not null && !string.IsNullOrWhiteSpace(launchVersion.Logging?.Client?.Argument))
        {
            var arg = launchVersion.Logging!.Client!.Argument!.Replace("${path}", prepared.LogConfigPath);
            versionJvm.Add(arg);
        }

        var game = new List<string>();
        if (launchVersion.Arguments?.Game is { Count: > 0 } gameEntries)
        {
            Rules.ExpandArguments(gameEntries, Replace, game);
        }
        else if (!string.IsNullOrWhiteSpace(launchVersion.MinecraftArguments))
        {
            foreach (var token in SplitCommandLine(launchVersion.MinecraftArguments)) game.Add(Replace(token));
        }
        else
        {
            throw new InvalidOperationException("Sürüm oyun argümanları eksik (arguments.game / minecraftArguments yok).");
        }

        if (TryParseServerAddress(o.ServerAddress, out var serverHost, out var serverPort))
        {
            if (!game.Contains("--server") && !game.Contains("--quickPlayMultiplayer"))
            {
                game.Add("--server");
                game.Add(serverHost);
                game.Add("--port");
                game.Add(serverPort.ToString());
                Log($"Otomatik bağlantı: {serverHost}:{serverPort}");
            }
        }

        var mainClass = string.IsNullOrWhiteSpace(launchVersion.MainClass)
            ? throw new InvalidOperationException("Sürüm bilgisi eksik: mainClass yok.")
            : launchVersion.MainClass!;

        // ---- Java sürecini başlat ----
        var psi = new ProcessStartInfo
        {
            FileName = prepared.Java.Path,
            WorkingDirectory = o.GameDir,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        psi.ArgumentList.Add($"-Xmx{o.RamMb}M");
        psi.ArgumentList.Add($"-Xms{Math.Min(o.RamMb, 512)}M");
        foreach (var a in versionJvm) psi.ArgumentList.Add(a);
        foreach (var a in SplitCommandLine(o.JvmArgs)) psi.ArgumentList.Add(a);
        psi.ArgumentList.Add(mainClass);
        foreach (var a in game) psi.ArgumentList.Add(a);

        ct.ThrowIfCancellationRequested();
        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var logFilter = new LogXmlFormatter();
        proc.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (logFilter)
            {
                foreach (var line in logFilter.Push(e.Data))
                {
                    if (line.Length > 0) emit(new LaunchLogEvent(line, "stdout"));
                }
            }
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is not null) emit(new LaunchLogEvent(e.Data, "stderr"));
        };

        if (!proc.Start()) throw new InvalidOperationException("Java süreci başlatılamadı.");
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        Log($"Java süreci başlatıldı (PID {proc.Id}) — {launchVersion.Id}, {o.RamMb} MB RAM, {classpath.Count} sınıf yolu.");
        return proc;
    }

    public static List<string> SplitCommandLine(string? line)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(line)) return result;
        var current = new StringBuilder();
        var inQuotes = false;
        var has = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '\\' && inQuotes && i + 1 < line.Length && line[i + 1] == '"')
            {
                current.Append('"');
                i++;
                has = true;
                continue;
            }
            if (c == '"')
            {
                inQuotes = !inQuotes;
                has = true;
                continue;
            }
            if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (has)
                {
                    result.Add(current.ToString());
                    current.Clear();
                    has = false;
                }
                continue;
            }
            current.Append(c);
            has = true;
        }
        if (has) result.Add(current.ToString());
        return result;
    }

    public static bool TryParseServerAddress(string? address, out string host, out int port)
    {
        host = "";
        port = 25565;
        var s = (address ?? "").Trim();
        if (s.Length == 0) return false;
        if (s.StartsWith("minecraft://", StringComparison.OrdinalIgnoreCase)) s = s["minecraft://".Length..];
        var colon = s.LastIndexOf(':');
        if (colon > 0 && colon < s.Length - 1 && !s.Contains(']'))
        {
            if (int.TryParse(s[(colon + 1)..], out var p))
            {
                s = s[..colon];
                port = p;
            }
        }
        host = s.Trim();
        if (host.Length == 0 || host.Any(char.IsWhiteSpace)) return false;
        if (port is < 1 or > 65535) port = 25565;
        return true;
    }
}
