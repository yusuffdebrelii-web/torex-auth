using System.Diagnostics;

namespace Mclauncher.Core.Minecraft;

public enum PrepareStageStatus
{
    Pending,
    Active,
    Done,
    Skipped,
    Failed
}

public sealed record PrepareStageState(
    string Id,
    string Label,
    PrepareStageStatus Status,
    long Done,
    long Total,
    int FilesDone,
    int FilesTotal,
    string? Detail,
    string? Note);

/// <summary>Hazırlık (indirme) akışının anlık görüntüsü. Her aşama ve genel ilerleme tek kaynaktan gelir.</summary>
public sealed record PrepareUpdate(
    IReadOnlyList<PrepareStageState> Stages,
    long Done,
    long Total,
    int FilesDone,
    int FilesTotal,
    double BytesPerSecond,
    TimeSpan Elapsed,
    TimeSpan? Remaining,
    double Percent,
    string? Detail,
    bool DownloadNeeded,
    bool Completed,
    string? LogLine = null);

public sealed class PrepareOptions
{
    public required string GameDir { get; init; }
    public required string CacheDir { get; init; }
    public required string RuntimeDir { get; init; }
    public required string McVersion { get; init; }
    public string? FabricLoader { get; init; }
    public string JavaPath { get; init; } = "";
    public required Action<PrepareUpdate> OnUpdate { get; init; }
    public required CancellationToken Ct { get; init; }
}

/// <summary>Oyunu başlatmak için gereken her şeyin hazır hâli (indirilmiş/doğrulanmış dosyalar ve Java).</summary>
public sealed class PreparedGame
{
    public required VersionJson Version { get; init; }
    public required string LaunchId { get; init; }
    public required string ClientJarPath { get; init; }
    public required string LibrariesDir { get; init; }
    public required string NativesDir { get; init; }
    public required ResolvedLibraries Resolved { get; init; }
    public required string? LogConfigPath { get; init; }
    public required JavaInfo Java { get; init; }
    public required int RequiredJavaMajor { get; init; }
}

/// <summary>Sürüm profili, istemci, (Fabric), kütüphaneler, varlıklar ve Java'yı hazırlar; indirilmesi gerekenleri indirir.</summary>
public static class GamePreparer
{
    public static async Task<PreparedGame> PrepareAsync(PrepareOptions o)
    {
        var ct = o.Ct;
        var fabric = string.IsNullOrWhiteSpace(o.FabricLoader) ? null : o.FabricLoader.Trim();

        var defs = new List<(string Id, string Label)>
        {
            ("profile", "Sürüm profili"),
            ("client", "İstemci (client.jar)")
        };
        if (fabric is not null) defs.Add(("fabric", "Fabric profili"));
        defs.Add(("libraries", "Kütüphaneler"));
        defs.Add(("assets", "Varlıklar"));
        defs.Add(("java", "Java"));

        var tracker = new PrepareTracker(o.OnUpdate, defs);
        ct.ThrowIfCancellationRequested();

        // ---- Sürüm profili ----
        tracker.Activate("profile", "Sürüm bilgileri alınıyor…");
        var manifest = await Manifests.GetManifestAsync(o.CacheDir, false, ct).ConfigureAwait(false);
        var summary = manifest.Versions.FirstOrDefault(v => v.Id == o.McVersion)
                      ?? throw new InvalidOperationException($"Sürüm bulunamadı: {o.McVersion}");
        Directory.CreateDirectory(o.GameDir);
        var versionDir = Path.Combine(o.GameDir, "versions", o.McVersion);
        Directory.CreateDirectory(versionDir);
        var versionJsonPath = Path.Combine(versionDir, o.McVersion + ".json");
        var clientJarPath = Path.Combine(versionDir, o.McVersion + ".jar");

        await Downloader.DownloadFilesAsync(
            [new DownloadItem(summary.Url, versionJsonPath, summary.Sha1)],
            p => tracker.Progress("profile", p, "Sürüm bilgileri alınıyor…"),
            ct).ConfigureAwait(false);
        var version = VersionJson.Parse(await File.ReadAllTextAsync(versionJsonPath, ct).ConfigureAwait(false));
        if (string.IsNullOrEmpty(version.Id)) version.Id = o.McVersion;
        tracker.Complete("profile");

        // ---- İstemci jar ----
        var client = version.Downloads?.Client ?? throw new InvalidOperationException("Sürüm bilgisi eksik: client.jar indirme adresi yok.");
        tracker.Activate("client", "İstemci (client.jar) indiriliyor…");
        await Downloader.DownloadFilesAsync(
            [new DownloadItem(client.Url ?? throw new InvalidOperationException("client.jar adresi boş."), clientJarPath, client.Sha1, null, client.Size)],
            p => tracker.Progress("client", p, "İstemci (client.jar) indiriliyor…"),
            ct).ConfigureAwait(false);
        tracker.Complete("client", log: "İstemci hazır (client.jar).");

        // ---- Fabric profili ----
        var launchVersion = version;
        if (fabric is not null)
        {
            tracker.Activate("fabric", "Fabric profili alınıyor…");
            VersionJson profile;
            var profileId = $"fabric-loader-{fabric}-{o.McVersion}";
            var profileDir = Path.Combine(o.GameDir, "versions", profileId);
            var profilePath = Path.Combine(profileDir, profileId + ".json");
            try
            {
                profile = await Fabric.GetProfileAsync(o.McVersion, fabric, ct).ConfigureAwait(false);
                profileId = profile.Id;
                profileDir = Path.Combine(o.GameDir, "versions", profileId);
                profilePath = Path.Combine(profileDir, profileId + ".json");
                Directory.CreateDirectory(profileDir);
                await File.WriteAllTextAsync(profilePath,
                    System.Text.Json.JsonSerializer.Serialize(profile, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                if (File.Exists(profilePath))
                {
                    tracker.Log($"Fabric profili alınamadı ({ex.Message}); önbellekteki profil kullanılıyor.");
                    profile = VersionJson.Parse(await File.ReadAllTextAsync(profilePath, ct).ConfigureAwait(false));
                }
                else
                {
                    throw new InvalidOperationException($"Fabric profili alınamadı: {ex.Message}", ex);
                }
            }
            launchVersion = VersionJson.Merge(version, profile);
            tracker.Complete("fabric", log: $"Fabric profili hazır: {launchVersion.Id}");
        }

        // ---- Kütüphaneler ----
        tracker.Activate("libraries", "Kütüphaneler indiriliyor…");
        var librariesDir = Path.Combine(o.GameDir, "libraries");
        var resolved = Libraries.ResolveLibraries(launchVersion.Libraries, librariesDir);
        await Downloader.DownloadFilesAsync(
            resolved.Downloads,
            p => tracker.Progress("libraries", p, "Kütüphaneler indiriliyor…"),
            ct).ConfigureAwait(false);
        var launchId = string.IsNullOrEmpty(launchVersion.Id) ? o.McVersion : launchVersion.Id;
        var nativesDir = Path.Combine(o.GameDir, "versions", launchId, "natives");
        Libraries.ExtractNatives(resolved.NativeJars, nativesDir);
        tracker.Complete("libraries", log: $"Kütüphaneler hazır ({resolved.Classpath.Count} jar).");

        // ---- Varlıklar ----
        tracker.Activate("assets", "Varlıklar (assets) indiriliyor…");
        await Assets.EnsureAssetsAsync(
            launchVersion,
            o.GameDir,
            p => tracker.Progress("assets", p, "Varlıklar (assets) indiriliyor…"),
            ct).ConfigureAwait(false);
        tracker.Complete("assets", log: "Varlıklar hazır.");

        // ---- Java (+ log yapılandırması) ----
        var requiredMajor = launchVersion.JavaVersion?.MajorVersion ?? 8;
        tracker.SetLabel("java", $"Java {requiredMajor}");
        tracker.Activate("java", $"Java {requiredMajor} hazırlanıyor…");
        string? logConfigPath = null;
        var logFile = launchVersion.Logging?.Client?.File;
        if (logFile is not null && !string.IsNullOrEmpty(logFile.Id) && !string.IsNullOrEmpty(logFile.Url))
        {
            logConfigPath = Path.Combine(o.GameDir, "assets", "log_configs", logFile.Id);
            await Downloader.DownloadFilesAsync(
                [new DownloadItem(logFile.Url, logConfigPath, logFile.Sha1, null, logFile.Size)],
                null,
                ct).ConfigureAwait(false);
        }
        var java = await JavaRuntime.EnsureJavaAsync(
            requiredMajor,
            o.JavaPath,
            o.CacheDir,
            o.RuntimeDir,
            (done, total, detail) =>
            {
                var filesDone = total > 0 && done >= total ? 1 : 0;
                tracker.Progress("java", new DownloadProgress(done, total, filesDone, 1), $"Java {requiredMajor} indiriliyor…", detail);
            },
            line => tracker.Log(line),
            ct).ConfigureAwait(false);
        tracker.Complete("java", log: $"Java hazır: {java.Version} ({java.Path})");

        tracker.Finish();
        return new PreparedGame
        {
            Version = launchVersion,
            LaunchId = launchId,
            ClientJarPath = clientJarPath,
            LibrariesDir = librariesDir,
            NativesDir = nativesDir,
            Resolved = resolved,
            LogConfigPath = logConfigPath,
            Java = java,
            RequiredJavaMajor = requiredMajor
        };
    }
}

/// <summary>Aşama durumlarını, indirme hızını ve tahmini kalan süreyi hesaplayıp dinleyiciye yayar.</summary>
internal sealed class PrepareTracker
{
    private readonly Action<PrepareUpdate> _emit;
    private readonly Stopwatch _sw = Stopwatch.StartNew();
    private readonly List<Stage> _stages = [];
    private readonly object _sync = new();
    private long _lastSampleMs = -1;
    private long _lastSampleBytes;
    private double _speed;
    private string? _detail;
    private bool _downloadNeeded;
    private bool _completed;

    private sealed class Stage
    {
        public required string Id { get; init; }
        public required string Label { get; set; }
        public PrepareStageStatus Status;
        public long Done;
        public long Total;
        public long InitialDone;
        public int FilesDone;
        public int FilesTotal;
        public bool ProgressSeen;
        public bool HadMissing;
        public string? Detail;
        public string? Note;
    }

    public PrepareTracker(Action<PrepareUpdate> emit, IEnumerable<(string Id, string Label)> stages)
    {
        _emit = emit;
        foreach (var (id, label) in stages) _stages.Add(new Stage { Id = id, Label = label });
    }

    private Stage Find(string id) => _stages.First(s => s.Id == id);

    public void SetLabel(string id, string label)
    {
        lock (_sync)
        {
            Find(id).Label = label;
        }
    }

    public void Activate(string id, string? detail = null)
    {
        lock (_sync)
        {
            var st = Find(id);
            if (st.Status is PrepareStageStatus.Pending or PrepareStageStatus.Skipped) st.Status = PrepareStageStatus.Active;
            if (detail is not null)
            {
                st.Detail = detail;
                _detail = detail;
            }
            EmitLocked(null);
        }
    }

    public void Progress(string id, DownloadProgress p, string? detail, string? subDetail = null)
    {
        lock (_sync)
        {
            var st = Find(id);
            if (st.Status is PrepareStageStatus.Pending or PrepareStageStatus.Skipped) st.Status = PrepareStageStatus.Active;
            if (!st.ProgressSeen)
            {
                st.ProgressSeen = true;
                st.InitialDone = p.Done;
                st.HadMissing = p.FilesDone < p.FilesTotal;
                if (st.HadMissing) _downloadNeeded = true;
            }
            if (p.Done > st.Done) st.Done = p.Done;
            if (p.Total > st.Total) st.Total = p.Total;
            if (p.FilesDone > st.FilesDone) st.FilesDone = p.FilesDone;
            if (p.FilesTotal > st.FilesTotal) st.FilesTotal = p.FilesTotal;

            if (detail is not null)
            {
                st.Detail = detail;
                _detail = string.IsNullOrEmpty(subDetail) ? detail : $"{detail} • {subDetail}";
            }

            SampleSpeedLocked();
            EmitLocked(null);
        }
    }

    public void Complete(string id, string? note = null, string? log = null)
    {
        lock (_sync)
        {
            var st = Find(id);
            st.Status = PrepareStageStatus.Done;
            if (st.Total <= 0)
            {
                st.Total = Math.Max(1, st.Done);
                st.Done = st.Total;
            }
            else
            {
                st.Done = st.Total;
            }
            if (st.FilesTotal > 0) st.FilesDone = st.FilesTotal;
            st.Note = note ?? (st.HadMissing ? "indirildi" : st.ProgressSeen ? "güncel" : "hazır");
            EmitLocked(log);
        }
    }

    public void Log(string line)
    {
        lock (_sync) EmitLocked(line);
    }

    public void Finish()
    {
        lock (_sync)
        {
            _completed = true;
            _detail = "Hazırlık tamamlandı.";
            EmitLocked(null);
        }
    }

    private void SampleSpeedLocked()
    {
        long downloadedNow = 0;
        foreach (var s in _stages)
        {
            if (!s.ProgressSeen) continue;
            var delta = s.Done - s.InitialDone;
            if (delta > 0) downloadedNow += delta;
        }
        var nowMs = _sw.ElapsedMilliseconds;
        if (_lastSampleMs < 0)
        {
            _lastSampleMs = nowMs;
            _lastSampleBytes = downloadedNow;
            return;
        }
        var dt = nowMs - _lastSampleMs;
        if (dt < 350) return;
        var db = downloadedNow - _lastSampleBytes;
        if (db > 0)
        {
            var rate = db * 1000.0 / dt;
            _speed = _speed <= 0 ? rate : _speed * 0.65 + rate * 0.35;
        }
        _lastSampleMs = nowMs;
        _lastSampleBytes = downloadedNow;
    }

    private void EmitLocked(string? log)
    {
        long done = 0, total = 0;
        int filesDone = 0, filesTotal = 0;
        double percentSum = 0;
        var list = new List<PrepareStageState>(_stages.Count);
        foreach (var s in _stages)
        {
            if (s.Status is PrepareStageStatus.Active or PrepareStageStatus.Done or PrepareStageStatus.Failed)
            {
                done += s.Done;
                total += s.Total;
                filesDone += s.FilesDone;
                filesTotal += s.FilesTotal;
            }
            // Aşama başına eşit ağırlıklı, tek yönlü ilerleyen genel yüzde:
            // bekleyen aşama 0, tamamlanan 1, etkin aşama kendi oranı kadar sayılır.
            percentSum += s.Status switch
            {
                PrepareStageStatus.Done or PrepareStageStatus.Skipped => 1.0,
                PrepareStageStatus.Active => s.Total > 0 ? Math.Clamp((double)s.Done / s.Total, 0, 1) : (s.ProgressSeen ? 0.12 : 0.04),
                _ => 0.0
            };
            list.Add(new PrepareStageState(s.Id, s.Label, s.Status, s.Done, s.Total, s.FilesDone, s.FilesTotal, s.Detail, s.Note));
        }
        var percent = _stages.Count > 0 ? percentSum * 100.0 / _stages.Count : (_completed ? 100 : 0);
        if (_completed) percent = 100;

        TimeSpan? remaining = null;
        if (_completed)
        {
            remaining = TimeSpan.Zero;
        }
        else if (_speed > 1024 && total > done)
        {
            remaining = TimeSpan.FromSeconds((total - done) / _speed);
        }

        _emit(new PrepareUpdate(
            list,
            done,
            total,
            filesDone,
            filesTotal,
            _speed,
            _sw.Elapsed,
            remaining,
            percent,
            _detail,
            _downloadNeeded,
            _completed,
            log));
    }
}
