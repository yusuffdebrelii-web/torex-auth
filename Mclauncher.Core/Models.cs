using System.Text.Json.Serialization;

namespace Mclauncher.Core;

public sealed record AccountUser(string Username, string Email, string Uuid, long CreatedAt, bool IsAdmin = false, bool IsFounder = false);

public sealed record AuthSession(AccountUser? User, string ApiUrl, bool Online, bool Banned = false, string? BanReason = null, long BannedUntil = 0)
{
    public bool Permanent => Banned && BannedUntil < 0;
}

public sealed record RegisterInput(string Username, string Email, string Password);

public sealed record VerifyInput(string Email, string Code);

public sealed record ResendInput(string Email);

public sealed record LoginInput(string Identifier, string Password);

public sealed class AuthResponse
{
    public bool Ok { get; init; }
    public string? Error { get; init; }
    public bool? NeedsVerification { get; init; }
    public string? Email { get; init; }
    public string? DevCode { get; init; }
    public int? RemainingAttempts { get; init; }
    public int? RetryAfterSec { get; init; }
    public AccountUser? User { get; init; }
    public bool Banned { get; init; }
    public string? BanReason { get; init; }
    public long BannedUntil { get; init; }
    public string? BanUsername { get; init; }

    [JsonIgnore]
    public string? Token { get; init; }
}

public sealed record PingResponse(bool Ok, string? Url, string? Error);

public sealed record Settings
{
    public string GameDir { get; init; } = "";
    public int RamMb { get; init; } = 2048;
    public string JavaPath { get; init; } = "";
    public int Width { get; init; } = 854;
    public int Height { get; init; } = 480;
    public bool MinimizeOnLaunch { get; init; }
    public bool FpsBoost { get; init; } = true;
    public bool AutoPerformance { get; init; } = true;
    public string SkinPath { get; init; } = "";
    public string BackgroundPath { get; init; } = "";
    public string JvmArgs { get; init; } = "";
    public string LastVersion { get; init; } = "";
    public string LastFabric { get; init; } = "";
    public string ServerAddress { get; init; } = "";
    public string ApiUrl { get; init; } = "";
}

public sealed record SettingsPatch
{
    public string? GameDir { get; init; }
    public int? RamMb { get; init; }
    public string? JavaPath { get; init; }
    public int? Width { get; init; }
    public int? Height { get; init; }
    public bool? MinimizeOnLaunch { get; init; }
    public bool? FpsBoost { get; init; }
    public bool? AutoPerformance { get; init; }
    public string? SkinPath { get; init; }
    public string? BackgroundPath { get; init; }
    public string? JvmArgs { get; init; }
    public string? LastVersion { get; init; }
    public string? LastFabric { get; init; }
    public string? ServerAddress { get; init; }
    public string? ApiUrl { get; init; }
}

public sealed record SystemInfo(
    string Version,
    string Platform,
    string UserData,
    string DefaultGameDir,
    int TotalMemMb,
    int Cpus,
    string? DetectedJava,
    string? GpuName = null,
    int GpuVramMb = 0);

public sealed record VersionSummary(
    string Id,
    string Type,
    string Url,
    string Time,
    string ReleaseTime,
    string Sha1,
    int ComplianceLevel);

public sealed record VersionManifest(VersionManifestLatest Latest, List<VersionSummary> Versions);

public sealed record VersionManifestLatest(string Release, string Snapshot);

public sealed record FabricLoaderInfo(string Version, bool Stable);

public sealed record InstalledVersion(string Id, string McVersion, string? FabricLoader);

public sealed record LaunchRequest(string McVersion, string? FabricLoader);

public enum LaunchPhase
{
    Idle,
    Preparing,
    Libraries,
    Fabric,
    Assets,
    Java,
    Launching,
    Running,
    Stopping
}

public static class LaunchPhaseExtensions
{
    public static string ToWire(this LaunchPhase phase) => phase switch
    {
        LaunchPhase.Idle => "idle",
        LaunchPhase.Preparing => "preparing",
        LaunchPhase.Libraries => "libraries",
        LaunchPhase.Fabric => "fabric",
        LaunchPhase.Assets => "assets",
        LaunchPhase.Java => "java",
        LaunchPhase.Launching => "launching",
        LaunchPhase.Running => "running",
        LaunchPhase.Stopping => "stopping",
        _ => "idle"
    };
}

public sealed record ProgressInfo(
    string Phase,
    string Label,
    long Done,
    long Total,
    int FilesDone,
    int FilesTotal,
    string? Detail = null)
{
    public int Percent => Total > 0 ? (int)Math.Min(100, Math.Round(Done * 100.0 / Total)) : 0;
}

public abstract record LaunchEvent;

public sealed record LaunchStateEvent(LaunchPhase State) : LaunchEvent;

public sealed record LaunchProgressEvent(ProgressInfo Progress) : LaunchEvent;

public sealed record LaunchLogEvent(string Line, string Stream) : LaunchEvent;

public sealed record LaunchErrorEvent(string Message) : LaunchEvent;

public sealed record LaunchExitEvent(int? Code) : LaunchEvent;

public sealed record LaunchStartResult(bool Ok, string? Error);

public sealed record DownloadProgress(long Done, long Total, int FilesDone, int FilesTotal);
