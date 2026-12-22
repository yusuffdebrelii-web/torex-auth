using System.Text.Json;

namespace Mclauncher.Core;

public sealed class SettingsStore
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly object _lock = new();
    private readonly string _file;
    private readonly string _defaultGameDir;
    private Settings _current;

    public SettingsStore(string file, string defaultGameDir)
    {
        _file = file;
        _defaultGameDir = defaultGameDir;
        _current = Load();
    }

    public Settings Get()
    {
        lock (_lock) return _current;
    }

    public Settings Update(SettingsPatch patch)
    {
        lock (_lock)
        {
            var s = _current;
            if (patch.GameDir is not null) s = s with { GameDir = patch.GameDir };
            if (patch.RamMb is not null) s = s with { RamMb = patch.RamMb.Value };
            if (patch.JavaPath is not null) s = s with { JavaPath = patch.JavaPath };
            if (patch.Width is not null) s = s with { Width = patch.Width.Value };
            if (patch.Height is not null) s = s with { Height = patch.Height.Value };
            if (patch.MinimizeOnLaunch is not null) s = s with { MinimizeOnLaunch = patch.MinimizeOnLaunch.Value };
            if (patch.JvmArgs is not null) s = s with { JvmArgs = patch.JvmArgs };
            if (patch.LastVersion is not null) s = s with { LastVersion = patch.LastVersion };
            if (patch.LastFabric is not null) s = s with { LastFabric = patch.LastFabric };
            if (patch.ServerAddress is not null) s = s with { ServerAddress = patch.ServerAddress };
            if (patch.ApiUrl is not null) s = s with { ApiUrl = patch.ApiUrl };

            _current = Sanitize(s);
            Save(_current);
            return _current;
        }
    }

    private Settings Load()
    {
        try
        {
            if (File.Exists(_file))
            {
                var loaded = JsonSerializer.Deserialize<Settings>(File.ReadAllText(_file), JsonOpts);
                if (loaded is not null) return Sanitize(loaded);
            }
        }
        catch
        {
            // bozuk ayar dosyası → varsayılanlar
        }
        return Sanitize(new Settings());
    }

    private Settings Sanitize(Settings s)
    {
        return s with
        {
            GameDir = string.IsNullOrWhiteSpace(s.GameDir) ? _defaultGameDir : s.GameDir.Trim(),
            RamMb = Math.Clamp(s.RamMb <= 0 ? 2048 : s.RamMb, 512, 65536),
            JavaPath = (s.JavaPath ?? "").Trim(),
            Width = s.Width == 0 ? 854 : Math.Clamp(s.Width, 320, 7680),
            Height = s.Height == 0 ? 480 : Math.Clamp(s.Height, 240, 4320),
            JvmArgs = (s.JvmArgs ?? "").Trim(),
            LastVersion = (s.LastVersion ?? "").Trim(),
            LastFabric = (s.LastFabric ?? "").Trim(),
            ServerAddress = (s.ServerAddress ?? "").Trim(),
            ApiUrl = NormalizeApiUrl(s.ApiUrl)
        };
    }

    private static string NormalizeApiUrl(string? raw)
    {
        var url = (raw ?? "").Trim().TrimEnd('/');
        if (url.Length == 0) return "";
        if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            url = "http://" + url;
        return url.Length > 300 ? url[..300] : url;
    }

    private void Save(Settings settings)
    {
        try
        {
            var dir = Path.GetDirectoryName(_file);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = _file + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(settings, JsonOpts));
            File.Move(tmp, _file, overwrite: true);
        }
        catch
        {
            // ayar yazılamadı; oyun yine de mevcut ayarlarla çalışabilir
        }
    }
}
