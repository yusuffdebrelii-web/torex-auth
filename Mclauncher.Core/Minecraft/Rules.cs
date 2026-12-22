using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Mclauncher.Core.Minecraft;

public sealed class OsRule
{
    public string? Name { get; set; }
    public string? Version { get; set; }
    public string? Arch { get; set; }
}

public sealed class Rule
{
    public string Action { get; set; } = "allow";
    public OsRule? Os { get; set; }
    public Dictionary<string, bool>? Features { get; set; }
}

public static class Rules
{
    private static readonly Dictionary<string, bool> Features = new()
    {
        ["has_custom_resolution"] = true,
        ["is_demo_user"] = false,
        ["has_quick_plays_support"] = false,
        ["is_quick_play_singleplayer"] = false,
        ["is_quick_play_multiplayer"] = false,
        ["is_quick_play_realms"] = false
    };

    public static string CurrentOsName() =>
        OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "osx" : "linux";

    public static bool RulesAllow(List<Rule>? rules)
    {
        if (rules is null || rules.Count == 0) return true;
        var allowed = false;
        foreach (var rule in rules)
        {
            if (!Matches(rule)) continue;
            allowed = string.Equals(rule.Action, "allow", StringComparison.OrdinalIgnoreCase);
        }
        return allowed;
    }

    private static bool Matches(Rule rule)
    {
        if (rule.Os is not null)
        {
            if (!string.IsNullOrEmpty(rule.Os.Name) &&
                !string.Equals(rule.Os.Name, CurrentOsName(), StringComparison.OrdinalIgnoreCase))
                return false;

            if (!string.IsNullOrEmpty(rule.Os.Version))
            {
                try
                {
                    if (!Regex.IsMatch(Environment.OSVersion.VersionString, rule.Os.Version)) return false;
                }
                catch
                {
                    return false;
                }
            }

            if (!string.IsNullOrEmpty(rule.Os.Arch) && !ArchMatches(rule.Os.Arch)) return false;
        }

        if (rule.Features is not null)
        {
            foreach (var (key, expected) in rule.Features)
            {
                var actual = Features.TryGetValue(key, out var v) && v;
                if (actual != expected) return false;
            }
        }
        return true;
    }

    private static bool ArchMatches(string arch)
    {
        var current = RuntimeInformation.ProcessArchitecture;
        return arch.ToLowerInvariant() switch
        {
            "x86" => current == Architecture.X86,
            "x86_64" or "amd64" => current == Architecture.X64,
            "arm64" or "aarch64" => current == Architecture.Arm64,
            _ => false
        };
    }

    /// <summary>arguments.jvm / arguments.game listesindeki metin veya {rules, value} öğelerini açar.</summary>
    public static void ExpandArguments(List<JsonElement>? entries, Func<string, string> replace, List<string> output)
    {
        if (entries is null) return;
        foreach (var entry in entries)
        {
            if (entry.ValueKind == JsonValueKind.String)
            {
                output.Add(replace(entry.GetString() ?? ""));
                continue;
            }
            if (entry.ValueKind != JsonValueKind.Object) continue;

            List<Rule>? rules = null;
            if (entry.TryGetProperty("rules", out var rulesEl) && rulesEl.ValueKind == JsonValueKind.Array)
            {
                rules = rulesEl.Deserialize<List<Rule>>(JsonOpts);
            }
            if (!RulesAllow(rules)) continue;

            if (!entry.TryGetProperty("value", out var valueEl)) continue;
            if (valueEl.ValueKind == JsonValueKind.String)
            {
                output.Add(replace(valueEl.GetString() ?? ""));
            }
            else if (valueEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var v in valueEl.EnumerateArray())
                {
                    if (v.ValueKind == JsonValueKind.String) output.Add(replace(v.GetString() ?? ""));
                }
            }
        }
    }

    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web) { PropertyNameCaseInsensitive = true };
}
