using System.Globalization;

namespace Mclauncher.Core;

public static class Formatting
{
    private static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");

    public static string FormatBytes(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        string[] units = ["KB", "MB", "GB", "TB"];
        double value = bytes;
        var unit = -1;
        do
        {
            value /= 1024;
            unit++;
        } while (value >= 1024 && unit < units.Length - 1);
        return string.Create(Tr, $"{value:0.#} {units[unit]}");
    }

    public static string FormatDate(string? iso)
    {
        if (string.IsNullOrWhiteSpace(iso)) return "";
        return DateTimeOffset.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var dto)
            ? dto.ToLocalTime().ToString("d MMM yyyy", Tr)
            : iso;
    }

    public static string FormatDateTime(long epochMs)
    {
        var dto = DateTimeOffset.FromUnixTimeMilliseconds(epochMs).ToLocalTime();
        return dto.ToString("d MMM yyyy HH:mm", Tr);
    }

    public static string VersionTypeLabel(string? type) => type switch
    {
        "release" => "Kararlı",
        "snapshot" => "Snapshot",
        "old_beta" => "Eski Beta",
        "old_alpha" => "Eski Alpha",
        _ => type ?? "Bilinmiyor"
    };

    public static string CleanError(Exception err)
    {
        if (err is OperationCanceledException) return "İşlem iptal edildi.";
        var message = err.Message;
        if (err is HttpRequestException) return $"Ağ hatası: {message}";
        if (err is TaskCanceledException or TimeoutException) return "İstek zaman aşımına uğradı.";
        return message;
    }
}
