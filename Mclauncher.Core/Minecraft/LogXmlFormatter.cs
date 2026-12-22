using System.Globalization;
using System.Text.RegularExpressions;

namespace Mclauncher.Core.Minecraft;

/// <summary>
/// Minecraft istemcisi stdout'a log4j XML olayları yazar (LegacyXMLLayout, client-1.12.xml).
/// Bu sınıf olayları satır satır toplayıp okunabilir günlüklere çevirir:
/// [12:34:56] [main/INFO]: mesaj
/// </summary>
public sealed class LogXmlFormatter
{
    private static readonly Regex AttrRegex = new(@"(\w+)=""([^""]*)""", RegexOptions.Compiled);
    private static readonly Regex MessageCdataRegex = new(@"<log4j:Message><!\[CDATA\[(.*?)\]\]></log4j:Message>", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex MessageTextRegex = new(@"<log4j:Message>(.*?)</log4j:Message>", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex ThrowableCdataRegex = new(@"<log4j:Throwable><!\[CDATA\[(.*?)\]\]></log4j:Throwable>", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex ThrowableTextRegex = new(@"<log4j:Throwable>(.*?)</log4j:Throwable>", RegexOptions.Compiled | RegexOptions.Singleline);

    private readonly List<string> _buffer = new();
    private bool _inEvent;

    /// <summary>Bir stdout satırını işler; sıfır veya daha fazla biçimlendirilmiş satır döndürür.</summary>
    public IReadOnlyList<string> Push(string? line)
    {
        if (line is null) return [];
        var trimmed = line.TrimStart();
        if (!_inEvent)
        {
            if (trimmed.StartsWith("<log4j:Event", StringComparison.Ordinal))
            {
                if (trimmed.Contains("</log4j:Event>", StringComparison.Ordinal))
                    return FormatEvent([line]);
                _inEvent = true;
                _buffer.Clear();
                _buffer.Add(line);
                return [];
            }
            return [line];
        }

        _buffer.Add(line);
        if (trimmed.StartsWith("</log4j:Event>", StringComparison.Ordinal))
        {
            var raw = new List<string>(_buffer);
            _buffer.Clear();
            _inEvent = false;
            return FormatEvent(raw);
        }

        // Emniyet: kapanmamış olay tamponu sınırsız büyümesin.
        if (_buffer.Count > 4000)
        {
            var raw = new List<string>(_buffer);
            _buffer.Clear();
            _inEvent = false;
            return raw;
        }
        return [];
    }

    private static IReadOnlyList<string> FormatEvent(List<string> raw)
    {
        var first = raw[0];
        var level = "INFO";
        var thread = "main";
        long timestamp = 0;
        foreach (Match m in AttrRegex.Matches(first))
        {
            var key = m.Groups[1].Value;
            var val = m.Groups[2].Value;
            switch (key)
            {
                case "level":
                    level = val;
                    break;
                case "thread":
                    thread = val;
                    break;
                case "timestamp":
                    _ = long.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out timestamp);
                    break;
            }
        }

        var all = string.Join("\n", raw);
        var message = MatchCdata(MessageCdataRegex, MessageTextRegex, all);
        var throwable = MatchCdata(ThrowableCdataRegex, ThrowableTextRegex, all);
        if (message is null && throwable is null) return raw; // çözümlenemedi → ham hâlde ver

        var time = timestamp > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(timestamp).ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture)
            : DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        var prefix = $"[{time}] [{thread}/{level}]: ";

        var lines = new List<string>();
        var msg = Normalize(message);
        if (msg.Length > 0)
        {
            var parts = msg.Split('\n');
            lines.Add(prefix + parts[0]);
            for (var i = 1; i < parts.Length; i++)
                lines.Add(parts[i].Length > 0 ? prefix + parts[i] : "");
        }

        if (!string.IsNullOrWhiteSpace(throwable))
        {
            foreach (var part in Normalize(throwable).Split('\n'))
                lines.Add("    " + part);
        }
        return lines;
    }

    private static string Normalize(string? value) =>
        (value ?? "").Replace("\r\n", "\n").Replace('\r', '\n').TrimEnd('\n');

    private static string? MatchCdata(Regex cdata, Regex text, string all)
    {
        var m = cdata.Match(all);
        if (m.Success) return m.Groups[1].Value;
        m = text.Match(all);
        return m.Success ? m.Groups[1].Value : null;
    }
}
