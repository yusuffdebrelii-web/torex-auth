using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Mclauncher.Core.Account;

/// <summary>
/// Hesap API'siyle konuşan istemci. Oturum belirteci Windows DPAPI ile şifrelenmiş dosyada tutulur.
/// </summary>
public sealed class AuthClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http = new() { Timeout = Timeout.InfiniteTimeSpan };
    private readonly SemaphoreSlim _gate = new(1, 1);
    private string _apiBase = "";
    private string _sessionFile = "";
    private string? _token;
    private AccountUser? _cachedUser;

    public AuthClient()
    {
        _http.DefaultRequestHeaders.TryAddWithoutValidation("User-Agent", "MCLAUNCHER/1.0");
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    public string ApiBase => _apiBase;

    public void Init(string sessionFile, string apiBase)
    {
        _sessionFile = sessionFile;
        _apiBase = Normalize(apiBase);
        LoadSession();
    }

    public void SetApiBase(string apiBase) => _apiBase = Normalize(apiBase);

    private static string Normalize(string? url) => (url ?? "").Trim().TrimEnd('/');

    // ---------- Oturum dosyası ----------

#pragma warning disable CA1416
    private void LoadSession()
    {
        try
        {
            if (string.IsNullOrEmpty(_sessionFile) || !File.Exists(_sessionFile)) return;
            var json = JsonSerializer.Deserialize<SessionFile>(File.ReadAllText(_sessionFile), JsonOpts);
            if (string.IsNullOrWhiteSpace(json?.Token)) return;
            var protectedBytes = Convert.FromBase64String(json.Token);
            var bytes = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.CurrentUser);
            _token = Encoding.UTF8.GetString(bytes);
        }
        catch
        {
            _token = null;
        }
    }

    private void SaveSession()
    {
        try
        {
            if (string.IsNullOrEmpty(_sessionFile) || string.IsNullOrEmpty(_token)) return;
            var dir = Path.GetDirectoryName(_sessionFile);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var bytes = ProtectedData.Protect(Encoding.UTF8.GetBytes(_token), null, DataProtectionScope.CurrentUser);
            var json = JsonSerializer.Serialize(new SessionFile { Token = Convert.ToBase64String(bytes) }, JsonOpts);
            File.WriteAllText(_sessionFile, json);
        }
        catch
        {
            // oturum diske yazılamadı; bellek içi çalışmaya devam
        }
    }
#pragma warning restore CA1416

    private void ClearSession()
    {
        _token = null;
        _cachedUser = null;
        try
        {
            if (!string.IsNullOrEmpty(_sessionFile) && File.Exists(_sessionFile)) File.Delete(_sessionFile);
        }
        catch
        {
            // yok say
        }
    }

    private sealed class SessionFile
    {
        public string? Token { get; set; }
    }

    // ---------- HTTP ----------

    private async Task<(int Status, JsonElement? Json)> SendAsync(
        HttpMethod method,
        string path,
        object? body,
        bool auth,
        int timeoutMs,
        CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(_apiBase))
            throw new InvalidOperationException("Hesap sunucusu adresi tanımlı değil.");

        using var req = new HttpRequestMessage(method, _apiBase + path);
        if (body is not null)
            req.Content = new StringContent(JsonSerializer.Serialize(body, JsonOpts), Encoding.UTF8, "application/json");
        var token = _token;
        if (auth && !string.IsNullOrEmpty(token))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        using var res = await _http.SendAsync(req, cts.Token);
        var text = await res.Content.ReadAsStringAsync(cts.Token);
        JsonElement? json = null;
        if (!string.IsNullOrWhiteSpace(text))
        {
            try
            {
                using var doc = JsonDocument.Parse(text);
                json = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                json = null;
            }
        }
        return ((int)res.StatusCode, json);
    }

    private static string NetworkError(Exception ex)
    {
        if (ex is OperationCanceledException) return "İstek zaman aşımına uğradı. Hesap sunucusu yanıt vermiyor.";
        if (ex is HttpRequestException) return "Hesap sunucusuna ulaşılamadı. Sunucunun çalıştığından emin ol.";
        return ex.Message;
    }

    private static string? Str(JsonElement? json, string name)
    {
        if (json is not { ValueKind: JsonValueKind.Object } j) return null;
        if (!j.TryGetProperty(name, out var el)) return null;
        return el.ValueKind switch
        {
            JsonValueKind.String => el.GetString(),
            JsonValueKind.Number => el.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => null
        };
    }

    private static int? Int(JsonElement? json, string name)
    {
        if (json is not { ValueKind: JsonValueKind.Object } j) return null;
        if (!j.TryGetProperty(name, out var el)) return null;
        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var v)) return v;
        if (el.ValueKind == JsonValueKind.String && int.TryParse(el.GetString(), out var s)) return s;
        return null;
    }

    private static long? Long(JsonElement? json, string name)
    {
        if (json is not { ValueKind: JsonValueKind.Object } j) return null;
        if (!j.TryGetProperty(name, out var el)) return null;
        if (el.ValueKind == JsonValueKind.Number)
        {
            if (el.TryGetInt64(out var l)) return l;
            if (el.TryGetDouble(out var d)) return (long)d;
        }
        if (el.ValueKind == JsonValueKind.String && long.TryParse(el.GetString(), out var s)) return s;
        return null;
    }

    private static bool? Bool(JsonElement? json, string name)
    {
        if (json is not { ValueKind: JsonValueKind.Object } j) return null;
        if (!j.TryGetProperty(name, out var el)) return null;
        return el.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }

    private static AccountUser? ParseUser(JsonElement? json, string name = "user")
    {
        if (json is not { ValueKind: JsonValueKind.Object } j) return null;
        if (!j.TryGetProperty(name, out var u) || u.ValueKind != JsonValueKind.Object) return null;
        var username = u.TryGetProperty("username", out var un) ? un.GetString() : null;
        var email = u.TryGetProperty("email", out var em) ? em.GetString() : null;
        var uuid = u.TryGetProperty("uuid", out var id) ? id.GetString() : null;
        var createdAt = u.TryGetProperty("createdAt", out var ca) && ca.ValueKind == JsonValueKind.Number ? ca.GetInt64() : 0;
        var isAdmin = u.TryGetProperty("isAdmin", out var ia) && ia.ValueKind == JsonValueKind.True;
        var isFounder = u.TryGetProperty("isFounder", out var iff) && iff.ValueKind == JsonValueKind.True;
        if (username is null || email is null || uuid is null) return null;
        return new AccountUser(username, email, uuid, createdAt, isAdmin, isFounder);
    }

    private static AuthResponse ParseAuthResponse(int status, JsonElement? json, out string? token)
    {
        token = Str(json, "token");
        var ok = Bool(json, "ok") == true;
        return new AuthResponse
        {
            Ok = ok,
            Error = ok ? null : (Str(json, "error") ?? $"İstek başarısız oldu (HTTP {status})."),
            NeedsVerification = Bool(json, "needsVerification"),
            Email = Str(json, "email"),
            DevCode = Str(json, "devCode"),
            RemainingAttempts = Int(json, "remainingAttempts"),
            RetryAfterSec = Int(json, "retryAfterSec"),
            Banned = Bool(json, "banned") ?? false,
            BanReason = Str(json, "reason"),
            BannedUntil = Long(json, "bannedUntil") ?? 0,
            BanUsername = Str(json, "username"),
            User = ParseUser(json),
            Token = ok ? token : null
        };
    }

    // ---------- Genel API ----------

    public async Task<AuthSession> GetAuthStateAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (string.IsNullOrEmpty(_token))
                return new AuthSession(null, _apiBase, false);
            try
            {
                var (status, json) = await SendAsync(HttpMethod.Get, "/api/auth/me", null, true, 8000, ct).ConfigureAwait(false);
                if (status == 200)
                {
                    var user = ParseUser(json);
                    if (user is not null)
                    {
                        _cachedUser = user;
                        return new AuthSession(user, _apiBase, true);
                    }
                }
                if (status == 403 && Bool(json, "banned") == true)
                {
                    // Admin banı: oturum sunucuda iptal edildi; yerel oturumu da temizle ve nedeni istemciye taşı.
                    ClearSession();
                    return new AuthSession(null, _apiBase, true, true,
                        Str(json, "reason"), Long(json, "bannedUntil") ?? -1);
                }
                if (status == 401 || status == 403)
                {
                    ClearSession();
                    return new AuthSession(null, _apiBase, true);
                }
                return new AuthSession(_cachedUser, _apiBase, false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                return new AuthSession(_cachedUser, _apiBase, false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<AuthResponse> RegisterAsync(RegisterInput input, CancellationToken ct = default)
    {
        try
        {
            var (status, json) = await SendAsync(HttpMethod.Post, "/api/auth/register", input, false, 10000, ct).ConfigureAwait(false);
            return ParseAuthResponse(status, json, out _);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new AuthResponse { Ok = false, Error = NetworkError(ex) };
        }
    }

    public async Task<AuthResponse> ResendAsync(ResendInput input, CancellationToken ct = default)
    {
        try
        {
            var (status, json) = await SendAsync(HttpMethod.Post, "/api/auth/resend", input, false, 10000, ct).ConfigureAwait(false);
            return ParseAuthResponse(status, json, out _);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new AuthResponse { Ok = false, Error = NetworkError(ex) };
        }
    }

    public async Task<AuthResponse> VerifyAsync(VerifyInput input, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (status, json) = await SendAsync(HttpMethod.Post, "/api/auth/verify", input, false, 10000, ct).ConfigureAwait(false);
            var res = ParseAuthResponse(status, json, out var token);
            if (res.Ok && !string.IsNullOrEmpty(token) && res.User is not null)
            {
                _token = token;
                _cachedUser = res.User;
                SaveSession();
            }
            return res;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new AuthResponse { Ok = false, Error = NetworkError(ex) };
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<AuthResponse> LoginAsync(LoginInput input, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var (status, json) = await SendAsync(HttpMethod.Post, "/api/auth/login", input, false, 10000, ct).ConfigureAwait(false);
            var res = ParseAuthResponse(status, json, out var token);
            if (res.Ok && !string.IsNullOrEmpty(token) && res.User is not null)
            {
                _token = token;
                _cachedUser = res.User;
                SaveSession();
            }
            return res;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return new AuthResponse { Ok = false, Error = NetworkError(ex) };
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<AuthSession> LogoutAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (!string.IsNullOrEmpty(_token))
            {
                try
                {
                    await SendAsync(HttpMethod.Post, "/api/auth/logout", new { }, true, 5000).ConfigureAwait(false);
                }
                catch
                {
                    // sunucuya ulaşılamasa da yerel oturumu kapat
                }
            }
            ClearSession();
            return new AuthSession(null, _apiBase, false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<PingResponse> PingAsync(string? apiBaseOverride = null, CancellationToken ct = default)
    {
        var url = Normalize(string.IsNullOrWhiteSpace(apiBaseOverride) ? _apiBase : apiBaseOverride);
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url + "/api/health");
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(4000);
            using var res = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            if (res.IsSuccessStatusCode) return new PingResponse(true, url, null);
            return new PingResponse(false, url, $"Sunucu beklenmeyen yanıt verdi (HTTP {(int)res.StatusCode}).");
        }
        catch (OperationCanceledException)
        {
            return new PingResponse(false, url, "Bağlantı zaman aşımına uğradı.");
        }
        catch (Exception)
        {
            return new PingResponse(false, url, $"Sunucuya ulaşılamadı: {url}");
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _gate.Dispose();
    }
}
